const regions = [
  ["香港 HK", "HK", 32], ["日本 JP", "JP", 58], ["新加坡 SG", "SG", 69],
  ["美国 US", "US", 142], ["台湾 TW", "TW", 46]
];
const protocols = ["VLESS", "AnyTLS", "Trojan", "Shadowsocks"];
const routes = ["IPLC", "Transit", "IEPL", "Edge"];
const count = 156;

// A permutation distributes the four profiles across regions and protocols.
export function demoSample(index, step, at) {
  const profile = index * 71 % count;
  const slot = (step * 7 + index * 11) % 24;
  const failures = profile < 101 ? 0 : profile < 132 ? 1 + index % 2 : profile < 148 ? 4 + index % 7 : 24;
  if (slot < failures) return {at, state: "fail", reason: "ETIMEDOUT"};
  if (slot === 23 && index % 11 === 0) return {at, state: "skipped"};
  if (slot === 22 && index % 37 === 0) return {at, state: "error"};
  const wave = Math.sin(index * 1.3 + step * 0.64) + Math.cos(step * 1.37 + index);
  const jitter = profile >= 101 && slot % 5 === 0 ? 120 + slot * 8 : 0;
  const ms = regions[index % 5][2] + index % 23 + Math.round(wave * 4) + jitter;
  return {at, state: "ok", ms};
}

export function createDemo(now) {
  const proxies = {}, rows = [], groups = regions.map(([name]) => ({name, members: []}));
  for (let i = 0; i < count; i++) {
    const region = i % regions.length;
    const number = Math.floor(i / regions.length) + 1;
    const name = regions[region][1] + " " + routes[i % routes.length] + " " + String(number).padStart(2, "0");
    proxies[name] = {type: protocols[(i + number) % protocols.length]};
    groups[region].members.push(name);
    rows.push({name, index: i, samples: Array.from({length: 24}, (_, j) => demoSample(i, j, now - (23 - j) * 15000))});
  }
  for (const group of groups) {
    group.selected = group.members[1];
    proxies[group.name] = {type: "Selector", all: group.members, now: group.selected};
  }
  const hosts = ["github.com", "api.github.com", "cdn.jsdelivr.net", "developer.apple.com", "registry.npmjs.org",
    "docs.python.org", "upload.wikimedia.org", "support.mozilla.org", "pypi.org", "www.wikipedia.org", "crates.io", "www.rust-lang.org"];
  const connections = hosts.map((host, i) => {
    const group = groups[i % groups.length];
    return {metadata: {host, process: ["Safari", "Terminal", "Firefox"][i % 3]}, chains: [group.selected, group.name],
      rule: i % 3 ? "DomainSuffix" : "Match", upload: 4096 * (i + 1), download: 18137 * (i + 3)};
  });
  const snapshot = {schema: "network-dashboard/v1", collected_at: new Date(now).toISOString(),
    system: {resolvers: [{interface: "en0", nameservers: ["192.168.1.1"]}]},
    clash: {mode: "rule", tun: {enable: true, stack: "mixed", "dns-hijack": ["any:53"]}},
    dns: {enabled: true, mode: "fake-ip", listen: "127.0.0.1:1053", respect_rules: true, source: "demo.yaml",
      upstreams: ["https://dns.alidns.com/dns-query"], fallback: ["tls://1.1.1.1:853"], bootstrap: ["223.5.5.5"],
      proxy_server: ["223.6.6.6"], direct: ["192.168.1.1"], policy: {"+.lan": ["192.168.1.1"]}},
    groups, connections};
  return {proxies, rows, snapshot};
}
