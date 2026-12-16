import { IAkeylessRepository } from '../../core/interfaces/IAkeylessRepository';
import { AkeylessItem } from '../../types';
import { RepositoryError } from '../../core/errors';
import { logger } from '../../utils/logger';
import {
    augmentListItemsFailureMessage,
    buildCreateSecretArgs,
    buildDeleteItemArgs,
    buildGetSecretValueArgs,
    buildUpdateSecretArgs,
    execFirstSuccessfulArgs,
    normalizeListItemsNextPage,
    redactCliErrorMessage,
    warnIfCliBelowListItemsMinimum,
} from '../../utils/akeylessCliCompat';
import { promisify } from 'util';
import { execFile, ExecFileOptions } from 'child_process';

const execFileAsync = promisify(execFile);

/**
 * Akeyless Repository implementation
 * Implements Repository Pattern for data access
 */
export class AkeylessRepository implements IAkeylessRepository {
    private readonly akeylessPath: string;
    private readonly execArgsAsync: (args: string[], options?: ExecFileOptions) => Promise<{ stdout: string; stderr: string }>;

    constructor(akeylessPath: string = 'akeyless') {
        this.akeylessPath = akeylessPath;

        this.execArgsAsync = (args: string[], options?: ExecFileOptions) => {
            return execFileAsync(this.akeylessPath, args, {
                maxBuffer: 50 * 1024 * 1024, // 50MB buffer
                ...options
            }) as Promise<{ stdout: string; stderr: string }>;
        };
    }

    async listItems(): Promise<AkeylessItem[]> {
        try {
            logger.info('Getting items from Akeyless CLI with pagination...');

            await this.verifyCLIAvailable();
            await warnIfCliBelowListItemsMinimum(async () => {
                const { stdout, stderr } = await this.execArgsAsync(['--version']);
                return stdout + stderr;
            });

            const allItems: AkeylessItem[] = [];
            let nextPage: string | null = null;
            let pageCount = 0;

            do {
                pageCount++;
                logger.info(`Fetching page ${pageCount}...`);

                const { stdout } = await this.execArgsAsync(this.buildListArgs(nextPage));

                try {
                    const response = JSON.parse(stdout);
                    const items: AkeylessItem[] = response.items || [];
                    allItems.push(...items);
                    nextPage = normalizeListItemsNextPage(response);
                } catch (parseError) {
                    logger.error('Failed to parse Akeyless CLI response:', parseError);
                    throw new RepositoryError('Failed to parse Akeyless CLI response');
                }
            } while (nextPage);

            logger.info(`Retrieved ${allItems.length} items from Akeyless`);
            return allItems;
        } catch (error) {
            if (error instanceof RepositoryError) {
                throw error;
            }
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(augmentListItemsFailureMessage(`Failed to list items: ${msg}`));
        }
    }

    async getSecretValue(path: string, options?: { item?: AkeylessItem }): Promise<string> {
        try {
            logger.info(`Getting secret value for path: ${path}`);
            const ia =
                options?.item && typeof options.item.item_accessibility === 'number'
                    ? options.item.item_accessibility
                    : undefined;
            const { stdout } = await execFirstSuccessfulArgs(
                this.execArgsAsync,
                buildGetSecretValueArgs(path, { itemAccessibility: ia }),
                'get-secret-value'
            );

            try {
                const response = JSON.parse(stdout);
                if (response.value !== undefined) {
                    if (typeof response.value === 'string') {
                        return response.value;
                    }
                    if (typeof response.value === 'object') {
                        return JSON.stringify(response.value, null, 2);
                    }
                    return String(response.value);
                }
                if (typeof response === 'string') {
                    return response;
                }
                if (typeof response === 'object') {
                    return JSON.stringify(response, null, 2);
                }
                return String(response || '');
            } catch (parseError) {
                throw new RepositoryError('Failed to parse secret value response');
            }
        } catch (error) {
            if (error instanceof RepositoryError) {
                throw error;
            }
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(`Failed to get secret value: ${msg}`);
        }
    }

    async createSecret(path: string, value: string, _itemType: string = 'STATIC_SECRET'): Promise<void> {
        try {
            logger.info(`Creating secret at path: ${path}`);
            await execFirstSuccessfulArgs(
                this.execArgsAsync,
                buildCreateSecretArgs(path, value),
                'create-secret'
            );
            logger.info(`Secret created successfully at: ${path}`);
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(`Failed to create secret: ${msg}`);
        }
    }

    async updateSecret(path: string, value: string): Promise<void> {
        try {
            logger.info(`Updating secret at path: ${path}`);
            await execFirstSuccessfulArgs(
                this.execArgsAsync,
                buildUpdateSecretArgs(path, value),
                'update-secret'
            );
            logger.info(`Secret updated successfully at: ${path}`);
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(`Failed to update secret: ${msg}`);
        }
    }

    async deleteSecret(path: string): Promise<void> {
        try {
            logger.info(`Deleting secret at path: ${path}`);
            await execFirstSuccessfulArgs(
                this.execArgsAsync,
                buildDeleteItemArgs(path),
                'delete-item'
            );
            logger.info(`Secret deleted successfully at: ${path}`);
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(`Failed to delete secret: ${msg}`);
        }
    }

    async searchSecrets(pattern: string): Promise<AkeylessItem[]> {
        try {
            logger.info(`Searching secrets with pattern: ${pattern}`);
            const allItems = await this.listItems();
            const lowerPattern = pattern.toLowerCase();
            return allItems.filter(item =>
                item.item_name.toLowerCase().includes(lowerPattern)
            );
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(`Failed to search secrets: ${msg}`);
        }
    }

    /**
     * Lists a single page of items (for pagination support)
     */
    async listItemsPage(paginationToken?: string): Promise<{ items: AkeylessItem[], nextPage: string | null }> {
        try {
            logger.info(`Fetching page with token: ${paginationToken || 'none'}`);
            await warnIfCliBelowListItemsMinimum(async () => {
                const { stdout, stderr } = await this.execArgsAsync(['--version']);
                return stdout + stderr;
            });
            const { stdout } = await this.execArgsAsync(this.buildListArgs(paginationToken || null));

            try {
                const data = JSON.parse(stdout);
                const validTypes = ['STATIC_SECRET', 'DYNAMIC_SECRET', 'ROTATED_SECRET', 'CLASSIC_KEY'];
                const filteredItems = (data.items || []).filter((item: any) =>
                    validTypes.includes(item.item_type)
                );

                return {
                    items: filteredItems,
                    nextPage: normalizeListItemsNextPage(data),
                };
            } catch (parseError) {
                throw new RepositoryError('Failed to parse Akeyless CLI response');
            }
        } catch (error) {
            if (error instanceof RepositoryError) {
                throw error;
            }
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(augmentListItemsFailureMessage(`Failed to list items page: ${msg}`));
        }
    }

    /**
     * Gets dynamic secret value
     */
    async getDynamicSecretValue(secretName: string): Promise<any> {
        try {
            logger.info(`Getting dynamic secret value for: ${secretName}`);
            const { stdout } = await this.execArgsAsync(['get-dynamic-secret-value', '--name', secretName, '--json']);
            return JSON.parse(stdout);
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(`Failed to get dynamic secret value: ${msg}`);
        }
    }

    /**
     * Gets rotated secret value
     */
    async getRotatedSecretValue(secretName: string): Promise<any> {
        try {
            logger.info(`Getting rotated secret value for: ${secretName}`);
            const { stdout } = await this.execArgsAsync(['get-rotated-secret-value', '--name', secretName, '--json']);
            return JSON.parse(stdout);
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            throw new RepositoryError(`Failed to get rotated secret value: ${msg}`);
        }
    }

    private async verifyCLIAvailable(): Promise<void> {
        try {
            await this.execArgsAsync(['--version']);
        } catch (error) {
            throw new RepositoryError(
                'Akeyless CLI not found. Please install it first: https://docs.akeyless.io/docs/install-akeyless-cli'
            );
        }
    }

    private buildListArgs(nextPage: string | null): string[] {
        const args = ['list-items', '--json'];
        if (nextPage) {
            args.push('--pagination-token', nextPage);
        }
        return args;
    }
}
