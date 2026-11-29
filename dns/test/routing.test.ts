import { test } from 'node:test';
import assert from 'node:assert/strict';
import dns2 from 'dns2';
import {
	X360_PRIMARY_EXTRA_HOSTS, X360_SECONDARY_HOSTS, normalizeHost, resolveOurs, routingConfigFromEnv,
	type ProfileState
} from '../src/routing.ts';
import {
	KnownSources, NegativeCache, RCODE, RateLimiter, configFromEnv, createHandler, newStats, preserveEdnsSize,
	type Pkt
} from '../src/guard.ts';

const { Packet } = dns2 as unknown as { Packet: Pkt };
preserveEdnsSize(Packet);

const PRIMARY = '145.241.199.19';
const SECONDARY = '145.241.228.207';

const PROD_PROFILE: ProfileState = {
	suffixes: ['.nintendo.net', '.nintendowifi.net', '.openpak.org', '.xboxlive.com', '.live.com', '.playstation.net'],
	exact: [],
	overrides: {}
};

function query(name: string, type = 1): Buffer {
	const q = new Packet();
	q.header.id = 0x4242;
	q.header.rd = 1;
	q.questions.push({ name, type, class: 1 });
	return q.toBuffer();
}

test('normalizeHost lowercases and trims trailing dots', () => {
	assert.equal(normalizeHost('XEMACS.XBOXLIVE.COM.'), 'xemacs.xboxlive.com');
	assert.equal(normalizeHost('  Notice.Xbox.Com.. '), 'notice.xbox.com');
	assert.equal(normalizeHost(''), '');
});

test('Xbox 360 KDC/XEXDS names route to secondary while original-Xbox auth stays on primary', () => {
	const cfg = routingConfigFromEnv({
		SSSL_DNS_DEFAULT_ADDRESS: PRIMARY,
		SSSL_DNS_SECONDARY_ADDRESS: SECONDARY
	});

	// All 4 Xbox 360 secondary names (including uppercase as XAM queries them and trailing dots).
	for (const host of [
		...X360_SECONDARY_HOSTS,
		'XEMACS.XBOXLIVE.COM',
		'XEAS.XBOXLIVE.COM.',
		'XeTgs.XboxLive.Com',
		'XEXDS.xboxlive.com'
	]) {
		assert.equal(resolveOurs(host, cfg, PROD_PROFILE), SECONDARY, `${host} -> secondary`);
	}

	// All 6 original-Xbox discovery names (xb-dns AuthNames) MUST stay on primary (xb-auth UDP 88).
	for (const host of [
		'as.xboxlive.com', 'as.part.xboxlive.com',
		'macs.xboxlive.com', 'macs.part.xboxlive.com',
		'tgs.xboxlive.com', 'tgs.part.xboxlive.com',
		'MACS.XBOXLIVE.COM'
	]) {
		assert.equal(resolveOurs(host, cfg, PROD_PROFILE), PRIMARY, `${host} -> primary (xb-auth)`);
	}
});

test('Xbox 360 primary HTTP/WLID/Traefik names resolve to primary without hijacking unrelated domains', () => {
	const cfg = routingConfigFromEnv({
		SSSL_DNS_DEFAULT_ADDRESS: PRIMARY,
		SSSL_DNS_SECONDARY_ADDRESS: SECONDARY
	});

	// Primary Xbox 360 hosts under .xboxlive.com and .live.com.
	for (const host of [
		'xncsi.xboxlive.com',
		'progress.xboxlive.com',
		'profile.xboxlive.com',
		'content.xboxlive.com',
		'xuacs.xboxlive.com',
		'xstats.xboxlive.com',
		'liveinfo.xboxlive.com',
		'xnotify-production-origin.xboxlive.com',
		'sts.xboxlive.com',
		'xam.xboxlive.com',
		'xlink.xboxlive.com',
		'msac.xboxlive.com',
		'login.live.com'
	]) {
		assert.equal(resolveOurs(host, cfg, PROD_PROFILE), PRIMARY, `${host} -> primary`);
	}

	// Primary Xbox 360 hosts outside .xboxlive.com / .live.com.
	for (const host of [
		...X360_PRIMARY_EXTRA_HOSTS,
		'NOTICE.XBOX.COM',
		'NEXUS.PASSPORT.COM.',
		'MACS.XBOX.COM'
	]) {
		assert.equal(resolveOurs(host, cfg, PROD_PROFILE), PRIMARY, `${host} -> primary`);
	}

	// Unrelated domains under xbox.com / passport.com / elsewhere must NOT be hijacked.
	for (const host of ['www.xbox.com', 'support.xbox.com', 'foo.passport.com', 'example.com']) {
		assert.equal(resolveOurs(host, cfg, PROD_PROFILE), undefined, `${host} not hijacked`);
	}
});

test('SSSL_DNS_MAP_* is case-insensitive and takes precedence over secondary and profile overrides', () => {
	const cfg = routingConfigFromEnv({
		SSSL_DNS_DEFAULT_ADDRESS: PRIMARY,
		SSSL_DNS_SECONDARY_ADDRESS: SECONDARY,
		'SSSL_DNS_MAP_NNCS2.app.nintendowifi.net': SECONDARY,
		'SSSL_DNS_MAP_xexds.xboxlive.com': '198.51.100.55',
		SSSL_DNS_MAPFILE: '/ignored'
	});

	assert.equal(cfg.explicitMap['undefined'], undefined);
	assert.equal(resolveOurs('nncs2.app.nintendowifi.net', cfg, PROD_PROFILE), SECONDARY);
	assert.equal(resolveOurs('NNCS2.APP.NINTENDOWIFI.NET.', cfg, PROD_PROFILE), SECONDARY);
	assert.equal(resolveOurs('XEXDS.XBOXLIVE.COM', cfg, PROD_PROFILE), '198.51.100.55');
	assert.equal(resolveOurs('xemacs.xboxlive.com', cfg, PROD_PROFILE), SECONDARY);
});

test('profile.overrides routes secondary names when SSSL_DNS_SECONDARY_ADDRESS is unset', () => {
	const cfg = routingConfigFromEnv({ SSSL_DNS_DEFAULT_ADDRESS: PRIMARY });
	const profile: ProfileState = {
		...PROD_PROFILE,
		overrides: {
			'xemacs.xboxlive.com': SECONDARY,
			'nncs2.app.nintendowifi.net': SECONDARY
		}
	};
	assert.equal(resolveOurs('XEMACS.XBOXLIVE.COM', cfg, profile), SECONDARY);
	assert.equal(resolveOurs('nncs2.app.nintendowifi.net', cfg, profile), SECONDARY);
	// Without secondary env or override, single-box setups fall through to default address.
	assert.equal(resolveOurs('xeas.xboxlive.com', cfg, profile), PRIMARY);
});

test('invalid SSSL_DNS_SECONDARY_ADDRESS is rejected at startup', () => {
	assert.throws(
		() => routingConfigFromEnv({ SSSL_DNS_DEFAULT_ADDRESS: PRIMARY, SSSL_DNS_SECONDARY_ADDRESS: 'not-an-ip' }),
		/SSSL_DNS_SECONDARY_ADDRESS/
	);
	assert.throws(
		() => routingConfigFromEnv({ SSSL_DNS_DEFAULT_ADDRESS: PRIMARY, SSSL_DNS_SECONDARY_ADDRESS: '2001:db8::1' }),
		/SSSL_DNS_SECONDARY_ADDRESS/
	);
});

test('end-to-end with guard: Xbox 360 and original Xbox route cleanly and unknown callers stay refused', async () => {
	const routing = routingConfigFromEnv({
		SSSL_DNS_DEFAULT_ADDRESS: PRIMARY,
		SSSL_DNS_SECONDARY_ADDRESS: SECONDARY
	});
	const cfg = configFromEnv({ SSSL_DNS_RECURSION: 'known' });
	const upstreamCalls: Array<[ string, number ]> = [];
	const handle = createHandler({
		Packet,
		config: cfg,
		ours: name => resolveOurs(name, routing, PROD_PROFILE),
		upstream: async (name, type) => {
			upstreamCalls.push([ name, type ]);
			return { rcode: 0, tc: false, answers: [ { name, type: 1, class: 1, ttl: 60, address: '203.0.113.5' } ] };
		},
		limiter: new RateLimiter(cfg),
		negative: new NegativeCache(cfg.negativeTtl),
		known: new KnownSources(cfg.knownTtl, cfg.knownMax),
		stats: newStats()
	});

	async function ask(name: string, type: number, ip: string): Promise<Pkt> {
		let sent: Buffer | undefined;
		await handle(Packet.parse(query(name, type)), (r: Pkt) => { sent = r.toBuffer(); }, { address: ip, port: 53000, family: 'IPv4' });
		assert.ok(sent, 'expected response');
		return Packet.parse(sent);
	}

	// Random scanner gets REFUSED for example.com (closed resolver).
	assert.equal((await ask('example.com', 1, '198.51.100.99')).header.rcode, RCODE.REFUSED);
	assert.equal(upstreamCalls.length, 0);

	// Xbox 360 queries XEMACS (uppercase) -> gets secondary IP AND registers as known console.
	const xemacs = await ask('XEMACS.XBOXLIVE.COM', 1, '198.51.100.36');
	assert.equal(xemacs.header.rcode, RCODE.NOERROR);
	assert.equal(xemacs.answers[0].address, SECONDARY);

	// Xbox 360 queries notice.xbox.com and nexus.passport.com -> primary IP (never upstream).
	assert.equal((await ask('NOTICE.XBOX.COM', 1, '198.51.100.36')).answers[0].address, PRIMARY);
	assert.equal((await ask('nexus.passport.com', 1, '198.51.100.36')).answers[0].address, PRIMARY);

	// Xbox 360 AAAA for xexds -> empty NOERROR (never upstream).
	const xexds6 = await ask('xexds.xboxlive.com', 28, '198.51.100.36');
	assert.equal(xexds6.header.rcode, RCODE.NOERROR);
	assert.equal(xexds6.answers.length, 0);
	assert.equal(upstreamCalls.length, 0);

	// Original Xbox queries macs/as/tgs -> primary IP (xb-auth).
	for (const host of ['macs.xboxlive.com', 'as.xboxlive.com', 'tgs.xboxlive.com']) {
		assert.equal((await ask(host, 1, '198.51.100.1')).answers[0].address, PRIMARY);
	}
	assert.equal(upstreamCalls.length, 0);

	// Registered Xbox 360 can recurse for ordinary internet names; unregistered IP still refused.
	assert.equal((await ask('example.com', 1, '198.51.100.36')).answers[0].address, '203.0.113.5');
	assert.equal((await ask('example.com', 1, '198.51.100.99')).header.rcode, RCODE.REFUSED);
	assert.equal(upstreamCalls.length, 1);
});
