namespace identity_jwt;
import std;
import .internal.jwt_ec;
import .internal.jwt_rsa;
import .internal.jwt_json;
import .internal.jwt_radix;
fn decode(p: jwt_json::Pool&, text: const u8[:]) -> i64 {
    if text.len == 0 || text.len > 65536 || contains(text, 0) { return -1; }
    var level = 0; var quoted = false; var escape = false;
    for c in text {
        if quoted { if escape { escape = false; } else if c == 92 { escape = true; } else if c == 34 { quoted = false; } else if c < 32 { return -1; } }
        else if c == 34 { quoted = true; } else if c == 123 || c == 91 { level += 1; if level > 64 { return -1; } }
        else if c == 125 || c == 93 { level -= 1; if level < 0 { return -1; } }
    }
    if level != 0 || quoted { return -1; }
    let root, err = jwt_json::parse_json(p, text); return root;
}

fn unpack(s: const u8[:], out: u8[>..]&) -> bool {
    var line = 0; var col = 0;
    return s.len > 0 && !contains(s, 61) && jwt_radix::decode(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 6, 4, false, false, false, out, line, col) == 0;
}
struct Policy { issuer: u8[..512] = "", audience: u8[..512] = "", subject: u8[..253] = "", uid: u8[..128] = "", revoked: bool = false, }
struct Header { kid: u8[..128] = "", alg: u8[..5] = "", }
struct Identity { subject: u8[..253] = "", uid: u8[..128] = "", expires: i64 = 0, }
inline fn jwt_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; } if rc == 1 { return "invalid compact token"; } if rc == 2 { return "unsupported header"; } if rc == 3 { return "untrusted signing key"; } if rc == 4 { return "signature mismatch"; } if rc == 5 { return "invalid issuer or audience"; } if rc == 6 { return "outside validity interval"; } if rc == 7 { return "unknown service account"; } return "revoked";
}
// This is an untrusted routing hint until verify_token succeeds.
fn header(token: const u8[:], out: Header&) -> i64 {
    if token.len > 16384 || token.len == 0 || ends_with(token, ".") { return 1; }
    let parts = split(token, 46); if parts.len != 3 || parts[0].len > 1024 || parts[1].len == 0 || parts[2].len == 0 { return 1; }
    var raw = str(""); if !unpack(parts[0], raw) { return 1; }
    var p = jwt_json::Pool { .. }; let root = decode(p, raw);
    let kid = jwt_json::obj_get_str(p, root, "kid"); let alg = jwt_json::obj_get_str(p, root, "alg");
    if kid.len == 0 || kid.len > 128 || (alg != "ES256" && alg != "RS256") { return 2; }
    for c in kid { if !ascii::is_alnum(c) && !contains("-_", c) { return 2; } }
    let banned = ["crit", "b64", "jku", "jwk", "x5u", "x5c", "cty"]; for name in banned { if jwt_json::obj_has(p, root, name) { return 2; } }
    if jwt_json::obj_has(p, root, "typ") && jwt_json::obj_get_str(p, root, "typ") != "JWT" { return 2; }
    out = Header { kid, alg }; return 0;
}
fn date(p: const jwt_json::Pool&, root: i64, key: const u8[:]) -> i64 {
    let v = jwt_json::obj_get(p, root, key); if v < 0 || p.vals[v].kind != jwt_json::KIND_INT { return -1; } return p.vals[v].ival;
}
fn audience(p: const jwt_json::Pool&, root: i64, want: const u8[:]) -> bool {
    let field = jwt_json::obj_get(p, root, "aud"); if field < 0 || want.len == 0 { return false; }
    if p.vals[field].kind == jwt_json::KIND_STR { return jwt_json::as_str(p, field) == want; }
    let n = jwt_json::arr_len(p, field); if n == 0 || n > 64 { return false; } var seen = false;
    for i in n { let a = jwt_json::as_str(p, jwt_json::arr_get(p, field, i)); if a.len == 0 || contains(a, 0) { return false; } if a == want { seen = true; } }
    return seen;
}
fn signature(key: const u8[:], alg: const u8[:], msg: const u8[:], sig: const u8[:]) -> i64 {
    if alg == "ES256" {
        var ec = jwt_ec::PublicKey { .. }; if jwt_ec::init(ec, key) != 0 { return 3; }
        if jwt_ec::verify_ecdsa(ec, alg, msg, sig) != 0 { return 4; }
    } else if alg == "RS256" {
        var rsa = jwt_rsa::PublicKey { .. }; if jwt_rsa::init(rsa, key, 65537) != 0 { return 3; }
        if jwt_rsa::verify_rsa(rsa, alg, msg, sig) != 0 { return 4; }
    } else { return 3; } return 0;
}
fn verify_token(token: const u8[:], kid: const u8[:], alg: const u8[:], key: const u8[:], policy: const Policy&, now: i64, out: Identity&) -> i64 {
    var h = Header { .. }; let rc = header(token, h); if rc != 0 { return rc; }
    if h.kid[..] != kid || h.alg[..] != alg { return 3; }
    let parts = split(token, 46); var sig = str(""); var raw = str("");
    if !unpack(parts[2], sig) || !unpack(parts[1], raw) { return 1; }
    let valid = signature(key, alg, token[..parts[0].len + 1 + parts[1].len], sig); if valid != 0 { return valid; }
    var p = jwt_json::Pool { .. }; let root = decode(p, raw); if root < 0 { return 1; }
    if policy.issuer.len == 0 || jwt_json::obj_get_str(p, root, "iss") != policy.issuer[..] || !audience(p, root, policy.audience) { return 5; }
    let issued = date(p, root, "iat"); let start = date(p, root, "nbf"); let exp = date(p, root, "exp");
    if issued < 0 || start < 0 || now < issued || now < start || now >= exp { return 6; }
    let info = jwt_json::obj_get(p, root, "kubernetes.io"); let sa = jwt_json::obj_get(p, info, "serviceaccount");
    let ns = jwt_json::obj_get_str(p, info, "namespace"); let name = jwt_json::obj_get_str(p, sa, "name"); let uid = jwt_json::obj_get_str(p, sa, "uid"); let sub = jwt_json::obj_get_str(p, root, "sub");
    if ns.len == 0 || name.len == 0 || contains(ns, 58) || contains(name, 58) || contains(sub, 0) || contains(uid, 0) || uid.len == 0 || uid != policy.uid[..] || sub != policy.subject[..] || sub != str("system:serviceaccount:", ns, ":", name) { return 7; }
    if policy.revoked { return 8; }
    out = Identity { sub, uid, exp }; return 0;
}
