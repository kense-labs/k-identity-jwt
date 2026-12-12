namespace jwt_ec;
import std;
import .jwt_ecmod;
import .jwt_sha;
struct Point { x: jwt_ecmod::Num = jwt_ecmod::Num { .. }, y: jwt_ecmod::Num = jwt_ecmod::Num { .. }, z: jwt_ecmod::Num = jwt_ecmod::Num { .. } }
struct PublicKey { point: Point = Point { .. }, active: bool = false }
fn ecdsa_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid P-256 public key"; } if rc == 2 { return "unsupported algorithm"; } if rc == 3 { return "invalid signature encoding"; } return "signature mismatch"; }
fn prime() -> jwt_ecmod::Field { return jwt_ecmod::field("\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"); }
fn order() -> jwt_ecmod::Field { return jwt_ecmod::field("\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51"); }
fn base(f: const jwt_ecmod::Field&) -> Point {
    return Point { x: jwt_ecmod::enter(f, jwt_ecmod::load("\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96")), y: jwt_ecmod::enter(f, jwt_ecmod::load("\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5")), z: f.one };
}
fn twice(f: const jwt_ecmod::Field&, a: jwt_ecmod::Num) -> jwt_ecmod::Num { return jwt_ecmod::add(f, a, a); }
fn square(f: const jwt_ecmod::Field&, a: jwt_ecmod::Num) -> jwt_ecmod::Num { return jwt_ecmod::mul(f, a, a); }
fn inverse(f: const jwt_ecmod::Field&, a: jwt_ecmod::Num) -> jwt_ecmod::Num {
    let exp = jwt_ecmod::sub_raw(f.modulus, jwt_ecmod::small(2), 8); return jwt_ecmod::power(f, a, exp, 256);
}
// Jacobian point doubling for a = -3.
fn double_point(f: const jwt_ecmod::Field&, p: Point) -> Point {
    if jwt_ecmod::zero(p.z, 8) || jwt_ecmod::zero(p.y, 8) { return Point { .. }; }
    let delta = square(f, p.z); let gamma = square(f, p.y); let beta = jwt_ecmod::mul(f, p.x, gamma);
    let factor = jwt_ecmod::mul(f, jwt_ecmod::sub(f, p.x, delta), jwt_ecmod::add(f, p.x, delta));
    let alpha = jwt_ecmod::add(f, twice(f, factor), factor);
    let four = twice(f, twice(f, beta)); let x = jwt_ecmod::sub(f, square(f, alpha), twice(f, four));
    let z = twice(f, jwt_ecmod::mul(f, p.y, p.z));
    let y = jwt_ecmod::sub(f, jwt_ecmod::mul(f, alpha, jwt_ecmod::sub(f, four, x)), twice(f, twice(f, twice(f, square(f, gamma)))));
    return Point { x: x, y: y, z: z };
}
// The second operand has affine coordinates (z = 1).
fn plus(f: const jwt_ecmod::Field&, p: Point, q: Point) -> Point {
    if jwt_ecmod::zero(p.z, 8) { return q; }
    let zz = square(f, p.z);
    let h = jwt_ecmod::sub(f, jwt_ecmod::mul(f, q.x, zz), p.x);
    let r = jwt_ecmod::sub(f, jwt_ecmod::mul(f, q.y, jwt_ecmod::mul(f, p.z, zz)), p.y);
    if jwt_ecmod::zero(h, 8) { if jwt_ecmod::zero(r, 8) { return double_point(f, p); } return Point { .. }; }
    let hh = square(f, h); let hhh = jwt_ecmod::mul(f, h, hh); let v = jwt_ecmod::mul(f, p.x, hh);
    let x = jwt_ecmod::sub(f, jwt_ecmod::sub(f, square(f, r), hhh), twice(f, v));
    let y = jwt_ecmod::sub(f, jwt_ecmod::mul(f, r, jwt_ecmod::sub(f, v, x)), jwt_ecmod::mul(f, p.y, hhh));
    return Point { x: x, y: y, z: jwt_ecmod::mul(f, p.z, h) };
}
fn release(key: PublicKey&) { key = PublicKey { .. }; }
fn init(key: PublicKey&, encoded: const u8[:]) -> i64 {
    if encoded.len != 65 || encoded[0] != 4 { return 1; }
    let f = prime(); let x = jwt_ecmod::load(encoded[1..33]); let y = jwt_ecmod::load(encoded[33..]);
    if jwt_ecmod::cmp(x, f.modulus, 8) >= 0 || jwt_ecmod::cmp(y, f.modulus, 8) >= 0 { return 1; }
    let a = jwt_ecmod::enter(f, x); let b = jwt_ecmod::enter(f, y); let coef = jwt_ecmod::enter(f, jwt_ecmod::load("\x5a\xc6\x35\xd8\xaa\x3a\x93\xe7\xb3\xeb\xbd\x55\x76\x98\x86\xbc\x65\x1d\x06\xb0\xcc\x53\xb0\xf6\x3b\xce\x3c\x3e\x27\xd2\x60\x4b"));
    let cube = jwt_ecmod::mul(f, square(f, a), a); let rhs = jwt_ecmod::add(f, jwt_ecmod::sub(f, cube, jwt_ecmod::add(f, twice(f, a), a)), coef);
    if jwt_ecmod::cmp(square(f, b), rhs, 8) != 0 { return 1; }
    key = PublicKey { point: Point { x: a, y: b, z: f.one }, active: true }; return 0;
}
fn integer(s: const u8[:], p: i64&, value: jwt_ecmod::Num&) -> bool {
    if s.len - p < 3 || s[p] != 2 { return false; } let size = s[p + 1] as i64; p += 2;
    if size < 1 || size > 33 || size > s.len - p || s[p] >= 128 { return false; }
    let end = p + size; if s[p] == 0 && size > 1 { if s[p + 1] < 128 { return false; } p += 1; }
    if end - p > 32 { return false; } value = jwt_ecmod::load(s[p..end]); p = end; return true;
}
fn verify_ecdsa(key: const PublicKey&, algorithm: const u8[:], message: const u8[:], signature: const u8[:]) -> i64 {
    if !key.active { return 1; }
    var r = jwt_ecmod::Num { .. }; var s = jwt_ecmod::Num { .. };
    if algorithm == "ES256" {
        if signature.len != 64 { return 3; } r = jwt_ecmod::load(signature[0..32]); s = jwt_ecmod::load(signature[32..]);
    } else if algorithm == "ECDSA-P256-SHA256-DER" {
        if signature.len < 8 || signature.len > 72 || signature[0] != 48 || signature[1] != signature.len - 2 { return 3; }
        var p = 2; if !integer(signature, p, r) || !integer(signature, p, s) || p != signature.len { return 3; }
    } else { return 2; }
    let n = order(); if jwt_ecmod::zero(r, 8) || jwt_ecmod::zero(s, 8) || jwt_ecmod::cmp(r, n.modulus, 8) >= 0 || jwt_ecmod::cmp(s, n.modulus, 8) >= 0 { return 3; }
    let hash = jwt_sha::sha256(message); var z = jwt_ecmod::load(hash);
    if jwt_ecmod::cmp(z, n.modulus, 8) >= 0 { z = jwt_ecmod::sub_raw(z, n.modulus, 8); }
    let w = inverse(n, jwt_ecmod::enter(n, s)); let a = jwt_ecmod::mul(n, w, z); let b = jwt_ecmod::mul(n, w, r);
    let f = prime(); let g = base(f); var sum = Point { .. };
    for i in 256 {
        sum = double_point(f, sum); if jwt_ecmod::bit(a, 255 - i) { sum = plus(f, sum, g); } if jwt_ecmod::bit(b, 255 - i) { sum = plus(f, sum, key.point); }
    }
    if jwt_ecmod::zero(sum.z, 8) { return 4; }
    var x = jwt_ecmod::leave(f, jwt_ecmod::mul(f, sum.x, inverse(f, square(f, sum.z))));
    if jwt_ecmod::cmp(x, n.modulus, 8) >= 0 { x = jwt_ecmod::sub_raw(x, n.modulus, 8); }
    return if jwt_ecmod::cmp(x, r, 8) == 0 { 0 } else { 4 };
}
