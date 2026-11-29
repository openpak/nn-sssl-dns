// OpenPak console routing: resolves which OpenPak host (primary or secondary)
// answers a console's DNS lookup before falling back to recursion.
//
// Kept free of third-party imports so the unit tests run directly with Node.

import { isIPv4 } from 'node:net';

// Xbox 360 hostnames whose services live on the secondary box (x360-kdc on
// UDP 88, x360-xexds on UDP 3074). Original Xbox discovery uses
// as/macs/tgs[.part].xboxlive.com on the primary box (xb-auth UDP 88), so
// these four never collide with original-Xbox traffic.
export const X360_SECONDARY_HOSTS: readonly string[] = [
	'xemacs.xboxlive.com',
	'xeas.xboxlive.com',
	'xetgs.xboxlive.com',
	'xexds.xboxlive.com'
];

// Xbox 360 hostnames outside the .xboxlive.com / .live.com profile families
// whose services live on the primary box (Traefik -> x360-notice for
// notice.xbox.com, x360-xuacs WLID TLS for nexus.passport.com; macs.xbox.com
// fails locally against OpenPak instead of reaching Microsoft).
export const X360_PRIMARY_EXTRA_HOSTS: readonly string[] = [
	'notice.xbox.com',
	'nexus.passport.com',
	'macs.xbox.com'
];

export function normalizeHost(name: string): string {
	return name.trim().toLowerCase().replace(/\.+$/, '');
}

export interface RoutingConfig {
	defaultAddress?: string;
	secondaryAddress?: string;
	explicitMap: Record<string, string>;
}

export function routingConfigFromEnv(env: NodeJS.ProcessEnv): RoutingConfig {
	const explicitMap: Record<string, string> = {};
	for (const variable of Object.keys(env)) {
		if (!variable.startsWith('SSSL_DNS_MAP_')) {
			continue;
		}
		const host = normalizeHost(variable.slice('SSSL_DNS_MAP_'.length));
		const address = env[variable]?.trim();
		if (host && address) {
			explicitMap[host] = address;
		}
	}
	const defaultAddress = env.SSSL_DNS_DEFAULT_ADDRESS?.trim() || undefined;
	const rawSecondary = env.SSSL_DNS_SECONDARY_ADDRESS?.trim();
	let secondaryAddress: string | undefined;
	if (rawSecondary) {
		if (!isIPv4(rawSecondary)) {
			throw new Error(`Invalid SSSL_DNS_SECONDARY_ADDRESS: ${rawSecondary} (must be IPv4)`);
		}
		secondaryAddress = rawSecondary;
	}
	return { defaultAddress, secondaryAddress, explicitMap };
}

export interface ProfileState {
	suffixes: readonly string[];
	exact: readonly string[];
	overrides?: Readonly<Record<string, string>>;
}

export function resolveOurs(
	name: string,
	config: RoutingConfig,
	profile: ProfileState
): string | undefined {
	const lower = normalizeHost(name);
	if (!lower) {
		return undefined;
	}
	// 1. Explicit per-host SSSL_DNS_MAP_<hostname> always wins.
	if (config.explicitMap[lower]) {
		return config.explicitMap[lower];
	}
	// 2. Xbox 360 secondary-box services (KDC + XEXDS) when secondary IP is set.
	if (config.secondaryAddress && X360_SECONDARY_HOSTS.includes(lower)) {
		return config.secondaryAddress;
	}
	// 3. Per-host overrides carried by the ceiling-filtered network profile.
	if (profile.overrides && profile.overrides[lower]) {
		return profile.overrides[lower];
	}
	if (!config.defaultAddress) {
		return undefined;
	}
	// 4. Xbox 360 primary-box names outside .xboxlive.com / .live.com.
	if (X360_PRIMARY_EXTRA_HOSTS.includes(lower)) {
		return config.defaultAddress;
	}
	// 5. Network profile suffix families and exact names.
	if (profile.suffixes.some(suffix => lower.endsWith(suffix)) || profile.exact.includes(lower)) {
		return config.defaultAddress;
	}
	return undefined;
}
