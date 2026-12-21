namespace jwt_radix;
import std;
inline fn message(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid character"; } if rc == 2 { return "invalid length or padding"; } if rc == 3 { return "nonzero tail bits"; } return "invalid options"; }
fn encode(src: const u8[:], alphabet: const u8[:], width: i64, quantum: i64, padded: bool, out: u8[>..]&) {
    let start = out.len; var bits = 0; var v = 0;
    for c in src {
        v = (v << 8) | c; bits += 8;
        while bits >= width { bits -= width; out.push(alphabet[v >> bits]); v &= (1 << bits) - 1; }
    }
    if bits > 0 { out.push(alphabet[v << (width - bits)]); }
    if padded { while (out.len - start) % quantum != 0 { out.push(61); } }
}
fn decode(src: const u8[:], alphabet: const u8[:], width: i64, quantum: i64, padded: bool, fold: bool, wrapped: bool, out: u8[>..]&, line: i64&, col: i64&) -> i64 {
    var lookup: i64[256] = [-1; 256]; for c, j in alphabet { lookup[c] = j; if fold && c >= 65 && c <= 90 { lookup[c + 32] = j; } }
    var bits = 0; var v = 0; var temp = str(""); var count = 0; var padding = 0; var p = 0; var row = 1; var column = 1;
    var last_row = 1; var last_col = 1;
    while p < src.len {
        line = row; col = column; let c = src[p]; p += 1;
        if wrapped && (c == 10 || c == 13) {
            if c == 13 && p < src.len && src[p] == 10 { p += 1; } row += 1; column = 1; continue;
        }
        column += 1;
        if c == 61 {
            if !padded || count % quantum == 0 || padding >= quantum - count % quantum { return 2; }
            padding += 1; continue;
        }
        if padding != 0 { return 2; } let x = lookup[c]; if x < 0 { return 1; }
        last_row = row; last_col = column - 1; count += 1; v = (v << width) | x; bits += width;
        if bits >= 8 { bits -= 8; temp.push((v >> bits) as u8); v &= (1 << bits) - 1; }
    }
    line = row; col = column;
    if bits >= width || (padded && (count + padding) % quantum != 0) { return 2; }
    if v != 0 { line = last_row; col = last_col; return 3; }
    out.append(temp); return 0;
}
