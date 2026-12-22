// Minimal uncompressed ZIP writer.
export const safePath = p => p.replace(/\\/g, '/').replace(/^[a-z-]+:\/*/i, '').split('/')
  .filter(s => s && s !== '.' && s !== '..')
  .map(s => s.replace(/[<>:"|?*\x00-\x1f]/g, '_').replace(/[. ]+$/, '_').slice(0, 100)).join('/') || 'unnamed';

const table = Array.from({ length: 256 }, (_, n) => {
  for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1;
  return n >>> 0;
});
const crc = b => (b.reduce((c, x) => table[(c ^ x) & 255] ^ (c >>> 8), ~0) ^ -1) >>> 0;
const record = (...fields) => new Uint8Array(fields.flatMap(([v, n]) => Array.from({ length: n }, (_, i) => (v >>> (8 * i)) & 255)));

export function zip(files) {
  const enc = new TextEncoder(), body = [], dir = [];
  let offset = 0, dirSize = 0;
  for (const [name, content] of files) {
    const n = enc.encode(name), d = enc.encode(content);
    const meta = [[20, 2], [0x800, 2], [0, 2], [0, 2], [33, 2], [crc(d), 4], [d.length, 4], [d.length, 4], [n.length, 2], [0, 2]];
    const local = record([0x04034b50, 4], ...meta);
    const central = record([0x02014b50, 4], [20, 2], ...meta, [0, 2], [0, 2], [0, 2], [0, 4], [offset, 4]);
    body.push(local, n, d);
    dir.push(central, n);
    offset += local.length + n.length + d.length;
    dirSize += central.length + n.length;
  }
  const end = record([0x06054b50, 4], [0, 4], [files.size, 2], [files.size, 2], [dirSize, 4], [offset, 4], [0, 2]);
  return new Blob([...body, ...dir, end]);
}
