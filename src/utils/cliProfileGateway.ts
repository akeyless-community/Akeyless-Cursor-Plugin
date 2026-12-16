/**
 * Read/write Default Gateway URL from ~/.akeyless/profiles/<profile>.toml (CLI stores it there).
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const SAFE_PROFILE_RE = /^[A-Za-z0-9._-]+$/;

export function validateProfileName(profile: string): string {
    const trimmed = profile.trim() || 'default';
    if (!SAFE_PROFILE_RE.test(trimmed) || trimmed === '.' || trimmed === '..' || trimmed.includes('..')) {
        throw new Error(`Invalid Akeyless CLI profile name: ${trimmed}`);
    }
    return trimmed;
}

export function normalizeGatewayBase(url: string): string {
    return url.trim().replace(/\/+$/, '');
}

export function readProfileGatewayUrl(profile: string): string | undefined {
    const safeProfile = validateProfileName(profile);
    const profilesDir = path.resolve(os.homedir(), '.akeyless', 'profiles');
    const p = path.resolve(profilesDir, `${safeProfile}.toml`);
    if (!p.startsWith(profilesDir + path.sep)) {
        return undefined;
    }
    if (!fs.existsSync(p)) {
        return undefined;
    }
    const toml = fs.readFileSync(p, 'utf8');
    const m = toml.match(/gateway_url\s*=\s*['"]([^'"]*)['"]/);
    const raw = m?.[1]?.trim();
    if (!raw) {
        return undefined;
    }
    return normalizeGatewayBase(raw);
}
