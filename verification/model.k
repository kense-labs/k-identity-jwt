import std;
import identity_jwt from "..";
fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() {
    let issuer = "https://kubernetes.default.svc.cluster.local";
    let subject = "system:serviceaccount:default:reader";
    let valid = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpcnN0IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6WyJhcGkiLCJub2RlIl0sImV4cCI6MjAwLCJpYXQiOjkwLCJuYmYiOjEwMCwianRpIjoiZml4dHVyZS0xIiwia3ViZXJuZXRlcy5pbyI6eyJuYW1lc3BhY2UiOiJkZWZhdWx0Iiwic2VydmljZWFjY291bnQiOnsibmFtZSI6InJlYWRlciIsInVpZCI6InUxIn19fQ.tXzuVhkOGjbx8bu1KojbzjI6W8N_1PAnNaW-46oTkVB_pwruLXXgCbpdbi0AQtEJQCIhyV_4MtstsCnhuW3hLw";
    let replacement = "eyJhbGciOiJSUzI1NiIsImtpZCI6Im5leHQiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6WyJhcGkiLCJub2RlIl0sImV4cCI6MjAwLCJpYXQiOjkwLCJuYmYiOjEwMCwianRpIjoiZml4dHVyZS0xIiwia3ViZXJuZXRlcy5pbyI6eyJuYW1lc3BhY2UiOiJkZWZhdWx0Iiwic2VydmljZWFjY291bnQiOnsibmFtZSI6InJlYWRlciIsInVpZCI6InUxIn19fQ.MBAwljblCxTZGQNPhErkcDgmemrPh9h5M7nhtwmuvLJau6_9sXiW1LqJLq9mkOzl3Jf9g2RIx0l415FI0xUOtvwZNtj118j2bFWrB6MfI79fesIbTtOxQfldkL_VtLeI7uT3b94YG1JiGlAQCt0VjxqZ6dfPdRngbSYBz8SchWdU7lE1LY55YlY6889YSlS9l8OfE22V6DsvFdWDnWVs7GhwZpv68Fscao7MgGUs6ECw-dtJlsqwjNZaWOvrknKu79Xk-cAeNt-rc3yTBm3ZFqOAGkBjIvTBcqm9sS_-AijZbVlqef883Xi9-wqWqdi2IWTg5Jwbgvqcuj0MKLGRoQ";

    var ec = str("\x04"); var rsa = str("");
    assert(identity_jwt::unpack("x0fFNhsAw0Wls0azM8gUjeoW4DZTsRW6zaUW47gH3g8", ec) && identity_jwt::unpack("MCmwKL0Ghs3tRDwujh8LG4kr4qYcB0pMyEhXrqFMgio", ec) && identity_jwt::unpack("iPRPd0kvNi8hg3SuO7bPZ8phNjBW0KIpce7X1SXnSuzhlLpsGjO8P9cv9CbpjYAcXSTvnSbtWyqrYLYj-quSLK2Wtb-kp0C0Eoc1QDB40Sqz-qnasliO11ivbyTnAw9A0l7Zj-5gBZcYCM8F6i0acQlBSQgljglUMgkO8B6Jm_AjRPX3IysfxSv1yGqEi0zWLbZu9P8FmcZ0WQ21_Fadkye1cDuJ9dGQELunW66gcS4c80swjNQm2nQk3LprRMEEHYcVYCtln2BsjMVjCI1x_pQYQciKC0B3fa0qa34CZ_JRjvN8HrPQ75x7C-jSSvLwvShgZo8jEGtU_PuLVAsfEQ", rsa));
    var policy = identity_jwt::Policy { issuer, "api", subject, "u1", false };
    let times = [99, 100, 199, 200]; var k = 0;
    for a in 2 { for b in 4 { for c in 6 { for d in 3 {
        var p = policy; if c == 1 { p.audience = "other"; } if c == 2 { p.subject = "other"; } if c == 3 { p.issuer = "other"; } if c == 4 { p.revoked = true; } if c == 5 { p.uid = "other"; }
        var out = identity_jwt::Identity { subject: "prior", .. }; let kid = if d == 1 { "other" } else if a == 0 { "first" } else { "next" };
        let alg = if a == 0 { "ES256" } else { "RS256" }; let token = if a == 0 { valid } else { replacement };
        var raw = str(token); if d == 2 { let i = raw.len - 5; raw[i] = if raw[i] == 65 { 66 as u8 } else { 65 as u8 }; }
        let rc = identity_jwt::verify_token(raw, kid, alg, if a == 0 { ec[..] } else { rsa[..] }, p, times[b], out);
        let want = (b == 1 || b == 2) && c == 0 && d == 0;
        law(k, want, rc == 0, if want { out.uid[..] == "u1" && out.subject[..] == subject && out.expires == 200 } else { out.uid.len == 0 && out.subject[..] == "prior" }); k += 1;
    } } } }
}
