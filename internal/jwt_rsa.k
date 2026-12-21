namespace jwt_rsa;
import std;
import .jwt_rsamod;
import .jwt_sha;
struct PublicKey { n: jwt_rsamod::Field = jwt_rsamod::Field { n: 0, modulus: jwt_rsamod::Num { .. }, inv: 0, one: jwt_rsamod::Num { .. } }, exponent: u32 = 0 }
inline fn rsa_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid public key"; } if rc == 2 { return "unsupported algorithm"; } if rc == 3 { return "invalid signature encoding"; } return "signature mismatch"; }
inline fn release(key: PublicKey&) { key = PublicKey { .. }; }
fn init(key: PublicKey&, modulus: const u8[:], exponent: u32) -> i64 {
    if modulus.len != 256 && modulus.len != 384 && modulus.len != 512 { return 1; }
    if modulus[0] < 128 || (modulus[modulus.len - 1] & 1) == 0 || exponent < 3 || (exponent & 1) == 0 { return 1; }
    key.n = jwt_rsamod::field(modulus); key.exponent = exponent; return 0;
}
fn pkcs(em: const u8[:], hash: const u8[:]) -> bool {
    let der = "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";
    let split_at = em.len - 52;
    if em[0] != 0 || em[1] != 1 || em[split_at] != 0 { return false; }
    for i in 2..split_at { if em[i] != 255 { return false; } }
    return em[split_at + 1..em.len - 32] == der && em[em.len - 32..] == hash;
}
fn verify_rsa(key: const PublicKey&, algorithm: const u8[:], message: const u8[:], signature: const u8[:]) -> i64 {
    if key.exponent == 0 || (key.n.n != 64 && key.n.n != 96 && key.n.n != 128) { return 1; }
    if algorithm != "RS256" { return 2; }
    if signature.len != key.n.n * 4 { return 3; }
    let x = jwt_rsamod::load(signature); if jwt_rsamod::cmp(x, key.n.modulus, key.n.n) >= 0 { return 3; }
    let base = jwt_rsamod::enter(key.n, x); let exp = jwt_rsamod::small(key.exponent); let v = jwt_rsamod::power(key.n, base, exp, 32);
    var em: u8[512] = [0; 512]; let normal = jwt_rsamod::leave(key.n, v); jwt_rsamod::store(normal, em[0..signature.len]);
    let hash = jwt_sha::sha256(message);
    let ok = pkcs(em[0..signature.len], hash);
    return if ok { 0 } else { 4 };
}
