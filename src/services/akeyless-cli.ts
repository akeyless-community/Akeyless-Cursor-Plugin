import { AkeylessItem } from '../types';
import { logger } from '../utils/logger';
import {
    augmentListItemsFailureMessage,
    buildCreateSecretArgs,
    buildGetSecretValueArgs,
    buildUpdateSecretArgs,
    execFirstSuccessfulArgs,
    GetSecretValueCliOpts,
    normalizeListItemsNextPage,
    redactCliErrorMessage,
    warnIfCliBelowListItemsMinimum,
} from '../utils/akeylessCliCompat';
import { promisify } from 'util';
import { execFile, ExecFileOptions } from 'child_process';

const execFileAsync = promisify(execFile);

const MAX_BUFFER = 50 * 1024 * 1024; // 50MB buffer to handle large secret lists

/** Max time for single secret-fetch CLI ops (describe-item / configure / get-secret-value). Avoids indefinite hang. */
const CLI_FETCH_TIMEOUT_MS = 180_000;

function runCli(args: string[], options?: ExecFileOptions): Promise<{ stdout: string; stderr: string }> {
    return execFileAsync('akeyless', args, {
        maxBuffer: MAX_BUFFER,
        ...options,
    }) as Promise<{ stdout: string; stderr: string }>;
}

function runCliFetch(args: string[]): Promise<{ stdout: string; stderr: string }> {
    return runCli(args, { timeout: CLI_FETCH_TIMEOUT_MS });
}

export class AkeylessCLI {
    constructor() {
        logger.info(' AkeylessCLI initialized');
    }

    /**
     * Lists all items from Akeyless using CLI directly with pagination support
     */
    async listItems(): Promise<AkeylessItem[]> {
        try {
            logger.info(' Getting items from Akeyless CLI with pagination...');

            try {
                await runCli(['--version']);
            } catch (error) {
                throw new Error('Akeyless CLI not found. Please install it first: https://docs.akeyless.io/docs/install-akeyless-cli');
            }

            await warnIfCliBelowListItemsMinimum(async () => {
                const { stdout, stderr } = await runCli(['--version']);
                return stdout + stderr;
            });

            const allItems: AkeylessItem[] = [];
            let nextPage: string | null = null;
            let pageCount = 0;

            do {
                pageCount++;
                logger.info(` Fetching page ${pageCount}...`);

                const args = ['list-items', '--json'];
                if (nextPage) {
                    args.push('--pagination-token', nextPage);
                }

                const { stdout } = await runCli(args);
                const data = JSON.parse(stdout);

                if (!data.items || data.items.length === 0) {
                    logger.info(` Empty response received, stopping pagination`);
                    break;
                }

                logger.info(` Received ${data.items.length} items from page ${pageCount}`);

                const validTypes = ['STATIC_SECRET', 'DYNAMIC_SECRET', 'ROTATED_SECRET', 'CLASSIC_KEY'];
                const filteredItems = data.items.filter((item: any) => {
                    return validTypes.includes(item.item_type);
                });

                logger.info(` Filtered to ${filteredItems.length} items of valid types from page ${pageCount}`);
                allItems.push(...filteredItems);

                nextPage = normalizeListItemsNextPage(data);

                if (nextPage) {
                    logger.info(` Next page token: ${nextPage}`);
                } else {
                    logger.info(` No more pages available`);
                }

            } while (nextPage && pageCount < 100);

            logger.info(` Completed listing items. Total pages: ${pageCount}, Total items: ${allItems.length}`);
            return allItems;
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            logger.error(' Failed to list items from CLI:', msg);
            throw new Error(augmentListItemsFailureMessage(`Failed to list items: ${msg}`));
        }
    }

    /**
     * Lists a single page of items from Akeyless using CLI
     */
    async listItemsPage(paginationToken?: string): Promise<{ items: AkeylessItem[], nextPage: string | null }> {
        try {
            logger.info(` Fetching page with token: ${paginationToken || 'none'}`);

            try {
                await runCli(['--version']);
            } catch (error) {
                throw new Error('Akeyless CLI not found. Please install it first: https://docs.akeyless.io/docs/install-akeyless-cli');
            }

            await warnIfCliBelowListItemsMinimum(async () => {
                const { stdout, stderr } = await runCli(['--version']);
                return stdout + stderr;
            });

            const args = ['list-items', '--json'];
            if (paginationToken) {
                args.push('--pagination-token', paginationToken);
            }

            logger.info(` Executing CLI command: akeyless ${args[0]}`);
            const { stdout } = await runCli(args);
            logger.info(` Raw CLI response length: ${stdout.length} characters`);

            const data = JSON.parse(stdout);
            logger.info(` Parsed response structure:`, {
                hasItems: !!data.items,
                itemsLength: data.items?.length || 0,
                hasNextPage: !!normalizeListItemsNextPage(data),
                nextPageToken: normalizeListItemsNextPage(data),
            });

            if (!data.items || data.items.length === 0) {
                logger.info(` Empty response received`);
                return { items: [], nextPage: null };
            }

            logger.info(` Received ${data.items.length} items from page`);

            const validTypes = ['STATIC_SECRET', 'DYNAMIC_SECRET', 'ROTATED_SECRET', 'CLASSIC_KEY'];
            const filteredItems = data.items.filter((item: any) => {
                return validTypes.includes(item.item_type);
            });

            logger.info(` Filtered to ${filteredItems.length} items of valid types`);

            if (filteredItems.length > 0) {
                logger.info(` Sample filtered items:`);
                filteredItems.slice(0, 3).forEach((item: any, index: number) => {
                    logger.info(`   ${index + 1}. ${item.item_name} (${item.item_type})`);
                });
            }

            return {
                items: filteredItems,
                nextPage: normalizeListItemsNextPage(data),
            };
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            logger.error(' Failed to list items page from CLI:', msg);
            throw new Error(augmentListItemsFailureMessage(`Failed to list items page: ${msg}`));
        }
    }

    /**
     * Lists Gateway clusters for the account (`cluster_url`, `customer_fragments`).
     * Prefer this over describe-item when resolving Default Gateway URL for custom-key secrets.
     */
    async listGateways(profile?: string): Promise<unknown> {
        logger.info(`CLI: list-gateways (timeout ${CLI_FETCH_TIMEOUT_MS / 1000}s)`);
        const args = ['list-gateways', '--json'];
        if (profile?.trim()) {
            args.push('--profile', profile.trim());
        }
        try {
            const { stdout } = await runCliFetch(args);
            logger.info('CLI: list-gateways completed');
            return JSON.parse(stdout);
        } catch (e) {
            const msg = redactCliErrorMessage(e instanceof Error ? e.message : String(e));
            if (msg.includes('timeout') || msg.includes('ETIMEDOUT')) {
                throw new Error(
                    `list-gateways timed out after ${CLI_FETCH_TIMEOUT_MS / 1000}s. ${msg}`
                );
            }
            throw new Error(msg);
        }
    }

    /**
     * Item details including gateway cluster URL (`--gateway-details`).
     */
    async describeItemWithGatewayDetails(secretName: string, cliOpts?: GetSecretValueCliOpts): Promise<unknown> {
        await runCli(['--version']);
        const args: string[] = [
            'describe-item',
            '--name',
            secretName,
            '--gateway-details=true',
            '--json',
        ];
        if (cliOpts?.profile?.trim()) {
            args.push('--profile', cliOpts.profile.trim());
        }
        if (cliOpts?.itemAccessibility === 1) {
            args.push('--accessibility', 'personal');
        }
        logger.info(
            `CLI: describe-item --gateway-details (timeout ${CLI_FETCH_TIMEOUT_MS / 1000}s) — ${secretName}`
        );
        try {
            const { stdout } = await runCliFetch(args);
            logger.info('CLI: describe-item completed');
            return JSON.parse(stdout);
        } catch (e) {
            const msg = redactCliErrorMessage(e instanceof Error ? e.message : String(e));
            if (msg.includes('timeout') || msg.includes('ETIMEDOUT')) {
                throw new Error(
                    `describe-item timed out after ${CLI_FETCH_TIMEOUT_MS / 1000}s (network/gateway?). ${msg}`
                );
            }
            throw new Error(msg);
        }
    }

    /**
     * Sets Default Gateway URL on the CLI profile (same as `akeyless configure --gateway-url`).
     */
    async configureGatewayUrl(profile: string, gatewayUrl: string): Promise<void> {
        logger.info(`CLI: configure --gateway-url for profile "${profile}"`);
        try {
            await runCliFetch(
                ['configure', '--profile', profile, '--gateway-url', gatewayUrl, '--json']
            );
            logger.info('CLI: configure --gateway-url completed');
        } catch (e) {
            const msg = redactCliErrorMessage(e instanceof Error ? e.message : String(e));
            if (msg.includes('timeout') || msg.includes('ETIMEDOUT')) {
                throw new Error(
                    `configure --gateway-url timed out after ${CLI_FETCH_TIMEOUT_MS / 1000}s. ${msg}`
                );
            }
            throw new Error(msg);
        }
    }

    /**
     * Gets the value of a specific secret using CLI directly
     */
    async getSecretValue(secretName: string, cliOpts?: GetSecretValueCliOpts): Promise<any> {
        try {
            logger.info(` Getting secret value for: ${secretName}`);

            try {
                await runCli(['--version']);
            } catch (error) {
                throw new Error('Akeyless CLI not found. Please install it first: https://docs.akeyless.io/docs/install-akeyless-cli');
            }

            logger.info(
                `CLI: get-secret-value (timeout ${CLI_FETCH_TIMEOUT_MS / 1000}s) — ${secretName}`
            );
            const { stdout } = await execFirstSuccessfulArgs(
                runCliFetch,
                buildGetSecretValueArgs(secretName, cliOpts),
                'get-secret-value'
            );

            const data = JSON.parse(stdout);

            logger.info(` Secret value retrieved successfully`);
            return data;
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            logger.error(' Failed to get secret value from CLI:', msg);
            if (msg.includes('timeout') || msg.includes('ETIMEDOUT')) {
                throw new Error(
                    `Failed to get secret value: CLI timed out after ${CLI_FETCH_TIMEOUT_MS / 1000}s (check VPN/network/gateway). ${msg}`
                );
            }
            throw new Error(`Failed to get secret value: ${msg}`);
        }
    }

    /**
     * Gets the value of a dynamic secret using CLI directly
     */
    async getDynamicSecretValue(secretName: string): Promise<any> {
        try {
            logger.info(` Getting dynamic secret value for: ${secretName}`);

            try {
                await runCli(['--version']);
            } catch (error) {
                throw new Error('Akeyless CLI not found. Please install it first: https://docs.akeyless.io/docs/install-akeyless-cli');
            }

            const { stdout } = await runCli(['get-dynamic-secret-value', '--name', secretName, '--json']);
            const data = JSON.parse(stdout);

            logger.info(` Dynamic secret value retrieved successfully`);
            return data;
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            logger.error(' Failed to get dynamic secret value from CLI:', msg);
            throw new Error(`Failed to get dynamic secret value: ${msg}`);
        }
    }

    /**
     * Gets the value of a rotated secret using CLI directly
     */
    async getRotatedSecretValue(secretName: string): Promise<any> {
        try {
            logger.info(` Getting rotated secret value for: ${secretName}`);

            try {
                await runCli(['--version']);
            } catch (error) {
                throw new Error('Akeyless CLI not found. Please install it first: https://docs.akeyless.io/docs/install-akeyless-cli');
            }

            const { stdout } = await runCli(['get-rotated-secret-value', '--name', secretName, '--json']);
            const data = JSON.parse(stdout);

            logger.info(` Rotated secret value retrieved successfully`);
            return data;
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            logger.error(' Failed to get rotated secret value from CLI:', msg);
            throw new Error(`Failed to get rotated secret value: ${msg}`);
        }
    }

    /**
     * Creates a new static secret in Akeyless
     */
    async createStaticSecret(secretName: string, secretValue: string): Promise<any> {
        try {
            logger.info(` Creating static secret: ${secretName}`);

            try {
                await runCli(['--version']);
            } catch (error) {
                throw new Error('Akeyless CLI not found. Please install it first: https://docs.akeyless.io/docs/install-akeyless-cli');
            }

            const { stdout } = await execFirstSuccessfulArgs(
                runCli,
                buildCreateSecretArgs(secretName, secretValue),
                'create-secret'
            );
            logger.info(` create-static-secret: succeeded with one of the CLI variants`);
            const data = JSON.parse(stdout);

            logger.info(` Static secret created successfully: ${secretName}`);
            return data;
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            logger.error(' Failed to create static secret:', msg);
            throw new Error(`Failed to create static secret: ${msg}`);
        }
    }

    /**
     * Updates an existing static secret value using CLI
     */
    async updateStaticSecret(secretName: string, secretValue: string): Promise<any> {
        try {
            logger.info(` Updating static secret: ${secretName}`);

            try {
                await runCli(['--version']);
            } catch (error) {
                throw new Error('Akeyless CLI not found. Please install it first: https://docs.akeyless.io/docs/install-akeyless-cli');
            }

            const { stdout } = await execFirstSuccessfulArgs(
                runCli,
                buildUpdateSecretArgs(secretName, secretValue),
                'update-secret-val'
            );
            logger.info(` update-static-secret: succeeded with one of the CLI variants`);
            const data = JSON.parse(stdout);

            logger.info(` Static secret updated successfully: ${secretName}`);
            return data;
        } catch (error) {
            const msg = redactCliErrorMessage(error instanceof Error ? error.message : String(error));
            logger.error(' Failed to update static secret:', msg);
            throw new Error(`Failed to update static secret: ${msg}`);
        }
    }
}
