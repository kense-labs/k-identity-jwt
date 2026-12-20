import std;
import identity_jwt from "..";
import identity_jwt.internal.jwt_json;
import identity_jwt.internal.jwt_radix;
fn main() {
    let issuer = "https://kubernetes.default.svc.cluster.local";
    let subject = "system:serviceaccount:default:reader";
    let valid = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpcnN0IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6WyJhcGkiLCJub2RlIl0sImV4cCI6MjAwLCJpYXQiOjkwLCJuYmYiOjEwMCwianRpIjoiZml4dHVyZS0xIiwia3ViZXJuZXRlcy5pbyI6eyJuYW1lc3BhY2UiOiJkZWZhdWx0Iiwic2VydmljZWFjY291bnQiOnsibmFtZSI6InJlYWRlciIsInVpZCI6InUxIn19fQ.tXzuVhkOGjbx8bu1KojbzjI6W8N_1PAnNaW-46oTkVB_pwruLXXgCbpdbi0AQtEJQCIhyV_4MtstsCnhuW3hLw";
    let replacement = "eyJhbGciOiJSUzI1NiIsImtpZCI6Im5leHQiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6WyJhcGkiLCJub2RlIl0sImV4cCI6MjAwLCJpYXQiOjkwLCJuYmYiOjEwMCwianRpIjoiZml4dHVyZS0xIiwia3ViZXJuZXRlcy5pbyI6eyJuYW1lc3BhY2UiOiJkZWZhdWx0Iiwic2VydmljZWFjY291bnQiOnsibmFtZSI6InJlYWRlciIsInVpZCI6InUxIn19fQ.MBAwljblCxTZGQNPhErkcDgmemrPh9h5M7nhtwmuvLJau6_9sXiW1LqJLq9mkOzl3Jf9g2RIx0l415FI0xUOtvwZNtj118j2bFWrB6MfI79fesIbTtOxQfldkL_VtLeI7uT3b94YG1JiGlAQCt0VjxqZ6dfPdRngbSYBz8SchWdU7lE1LY55YlY6889YSlS9l8OfE22V6DsvFdWDnWVs7GhwZpv68Fscao7MgGUs6ECw-dtJlsqwjNZaWOvrknKu79Xk-cAeNt-rc3yTBm3ZFqOAGkBjIvTBcqm9sS_-AijZbVlqef883Xi9-wqWqdi2IWTg5Jwbgvqcuj0MKLGRoQ";
    let wrong = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpcnN0IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6Im5vdC1hcGkiLCJleHAiOjIwMCwiaWF0Ijo5MCwibmJmIjoxMDAsImp0aSI6ImZpeHR1cmUtMSIsImt1YmVybmV0ZXMuaW8iOnsibmFtZXNwYWNlIjoiZGVmYXVsdCIsInNlcnZpY2VhY2NvdW50Ijp7Im5hbWUiOiJyZWFkZXIiLCJ1aWQiOiJ1MSJ9fX0.Jdv0KowRPDtl6AfcIAzLd2ZwfQImSZ2xdNuLgvDbqvThK_Ly9nZSMHdL1VOr8oSqsx83pzBkYPdoNZ6DFbHVew";
    let missing = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpcnN0IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6WyJhcGkiLCJub2RlIl0sImlhdCI6OTAsIm5iZiI6MTAwLCJqdGkiOiJmaXh0dXJlLTEiLCJrdWJlcm5ldGVzLmlvIjp7Im5hbWVzcGFjZSI6ImRlZmF1bHQiLCJzZXJ2aWNlYWNjb3VudCI6eyJuYW1lIjoicmVhZGVyIiwidWlkIjoidTEifX19.DYsoBBQSOh9KDcN7fsKE_fg7fs5Nqp8tPu4xSVKmbYFORwSO4t_Z-XQfm_oXRADrln2k1at_1faKKUBl8deraw";
    let duplicate = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpcnN0IiwidHlwIjoiSldUIn0.eyJleHAiOjIwMSwiaXNzIjoiaHR0cHM6Ly9rdWJlcm5ldGVzLmRlZmF1bHQuc3ZjLmNsdXN0ZXIubG9jYWwiLCJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6ZGVmYXVsdDpyZWFkZXIiLCJhdWQiOlsiYXBpIiwibm9kZSJdLCJleHAiOjIwMCwiaWF0Ijo5MCwibmJmIjoxMDAsImp0aSI6ImZpeHR1cmUtMSIsImt1YmVybmV0ZXMuaW8iOnsibmFtZXNwYWNlIjoiZGVmYXVsdCIsInNlcnZpY2VhY2NvdW50Ijp7Im5hbWUiOiJyZWFkZXIiLCJ1aWQiOiJ1MSJ9fX0.r3J19A8JPjrAWkSknRMXVTbGvKDgU9qo3dH9hbC3cRLFgtbv5nIMEfz2vbSS7zpEMHbcmJn02VNjn2D6FInaEw";
    let badalg = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpcnN0In0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6WyJhcGkiLCJub2RlIl0sImV4cCI6MjAwLCJpYXQiOjkwLCJuYmYiOjEwMCwianRpIjoiZml4dHVyZS0xIiwia3ViZXJuZXRlcy5pbyI6eyJuYW1lc3BhY2UiOiJkZWZhdWx0Iiwic2VydmljZWFjY291bnQiOnsibmFtZSI6InJlYWRlciIsInVpZCI6InUxIn19fQ.QyxriUml1H0OGlJtGIfEGmkU3IdZsTuMReSy479NkUVEJPlc_qzN9RDRQSj_FI08t7lVnCrGYO_c2GkbX-JKBA";
    let changed = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpcnN0IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6Im90aGVyIiwiYXVkIjpbImFwaSIsIm5vZGUiXSwiZXhwIjoyMDAsImlhdCI6OTAsIm5iZiI6MTAwLCJqdGkiOiJmaXh0dXJlLTEiLCJrdWJlcm5ldGVzLmlvIjp7Im5hbWVzcGFjZSI6ImRlZmF1bHQiLCJzZXJ2aWNlYWNjb3VudCI6eyJuYW1lIjoicmVhZGVyIiwidWlkIjoidTEifX19.T67cm1WfNlUEbGLXwVoZbrwktM_q3RGsZrTgZ_U5ctPwPNqcg_xPUzJYPpH371jiIsg4QSzSqcuXfJOwr0mQvQ";
    let future = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpcnN0IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6WyJhcGkiLCJub2RlIl0sImV4cCI6MjAwLCJpYXQiOjE1MCwibmJmIjoxMDAsImp0aSI6ImZpeHR1cmUtMSIsImt1YmVybmV0ZXMuaW8iOnsibmFtZXNwYWNlIjoiZGVmYXVsdCIsInNlcnZpY2VhY2NvdW50Ijp7Im5hbWUiOiJyZWFkZXIiLCJ1aWQiOiJ1MSJ9fX0.G-ESaBms8p2Bf5F9PuxjZkdp48qfIEp0qgvqzlY4fW1XKdm63SgKantLcpD4xtw8IvgXIsqLVbbjxzyOsFDQUw";
    let wronguid = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImZpcnN0IiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMuY2x1c3Rlci5sb2NhbCIsInN1YiI6InN5c3RlbTpzZXJ2aWNlYWNjb3VudDpkZWZhdWx0OnJlYWRlciIsImF1ZCI6WyJhcGkiLCJub2RlIl0sImV4cCI6MjAwLCJpYXQiOjkwLCJuYmYiOjEwMCwianRpIjoiZml4dHVyZS0xIiwia3ViZXJuZXRlcy5pbyI6eyJuYW1lc3BhY2UiOiJkZWZhdWx0Iiwic2VydmljZWFjY291bnQiOnsibmFtZSI6InJlYWRlciIsInVpZCI6InUyIn19fQ.qD5mRaamms6eWpqkSBZ1BxpkuX62fH65lBAC5MkrTtWm59XCbz4yJeg-0tHMxJKAFkSQJWwMuQQ98mcIvH796g";

    var ec = str("\x04"); var rsa = str("");
    assert(identity_jwt::unpack("x0fFNhsAw0Wls0azM8gUjeoW4DZTsRW6zaUW47gH3g8", ec) && identity_jwt::unpack("MCmwKL0Ghs3tRDwujh8LG4kr4qYcB0pMyEhXrqFMgio", ec) && identity_jwt::unpack("iPRPd0kvNi8hg3SuO7bPZ8phNjBW0KIpce7X1SXnSuzhlLpsGjO8P9cv9CbpjYAcXSTvnSbtWyqrYLYj-quSLK2Wtb-kp0C0Eoc1QDB40Sqz-qnasliO11ivbyTnAw9A0l7Zj-5gBZcYCM8F6i0acQlBSQgljglUMgkO8B6Jm_AjRPX3IysfxSv1yGqEi0zWLbZu9P8FmcZ0WQ21_Fadkye1cDuJ9dGQELunW66gcS4c80swjNQm2nQk3LprRMEEHYcVYCtln2BsjMVjCI1x_pQYQciKC0B3fa0qa34CZ_JRjvN8HrPQ75x7C-jSSvLwvShgZo8jEGtU_PuLVAsfEQ", rsa));
    var policy = identity_jwt::Policy { issuer, "api", subject, "u1", false };
    var result = identity_jwt::Identity { subject: "keep", .. };
    let bad = [wrong, missing, duplicate, badalg, changed, future, wronguid]; let codes = [5, 6, 1, 3, 7, 6, 7];
    for i in 7 { assert(identity_jwt::verify_token(bad[i], "first", "ES256", ec, policy, 100, result) == codes[i] && result.subject[..] == "keep"); }
    var altered = str(valid); altered[altered.len - 10] = if altered[altered.len - 10] == 65 { 66 as u8 } else { 65 as u8 };
    assert(identity_jwt::verify_token(altered, "first", "ES256", ec, policy, 100, result) == 4 && result.subject[..] == "keep");
    assert(identity_jwt::verify_token(valid, "first", "ES256", ec, policy, 100, result) == 0 && result.expires == 200);
    var revoked = policy; revoked.revoked = true;
    assert(identity_jwt::verify_token(valid, "first", "ES256", ec, revoked, 100, result) == 8);
    assert(identity_jwt::verify_token(replacement, "next", "RS256", rsa, policy, 200, result) == 6);
    assert(identity_jwt::verify_token(replacement, "next", "RS256", rsa, policy, 199, result) == 0 && result.uid[..] == "u1");
    assert(identity_jwt::jwt_diagnostic(8) == "revoked");
    exercise_val_branches();
    var rline = 0; var rcol = 0; var rout = str("");
    assert(jwt_radix::decode("AA\r\n==", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 6, 4, true, false, true, rout, rline, rcol) == 0 && rout[..] == "\0");
    print("E2E OK");
}
fn exercise_val_branches() {
    var vp = jwt_json::Pool { .. };
    let rich = "{\"a\":null,\"b\":true,\"c\":false,\"d\":-7,\"e\":1.5,\"f\":1.0,\"g\":[],\"h\":[1,2],\"i\":{},\"s\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u4e2d\\uD83D\\uDE00\"}";
    let rid, rerr = jwt_json::parse_json(vp, rich);
    assert(rid >= 0 && rerr.len == 0);
    let bads = ["", "\"", "\"\\", "\"\\x\"", "\"\\u12\"", "\"\\uGGGG\"", "\"\x01\"", "{1}", "{\"a\"1}", "{\"a\":1", "{\"a\":1 2}", "{\"a\":@}", "[1", "[1 2]", "[@]", "-", "@", "1 2"];
    for b in bads { let bid, berr = jwt_json::parse_json(vp, b); assert(bid < 0 && berr.len > 0); }
    let dup_id, dup_err = jwt_json::parse_json(vp, "{\"a\":1,\"a\":2}"); assert(dup_id < 0 && dup_err.len > 0);
    let ksp = jwt_json::intern(vp, "a"); jwt_json::obj_set_span(vp, rid, ksp, jwt_json::new_int(vp, 9));
    let empty_sp = jwt_json::intern(vp, ""); assert(empty_sp.len == 0);
    assert(jwt_json::as_str(vp, rid).len == 0 && jwt_json::as_str(vp, -1).len == 0);
    let harr = jwt_json::obj_get(vp, rid, "h");
    assert(jwt_json::arr_get(vp, harr, 1) >= 0 && jwt_json::arr_get(vp, harr, 99) == -1 && jwt_json::arr_get(vp, -1, 0) == -1);
    assert(jwt_json::obj_get(vp, -1, "a") == -1);
}
