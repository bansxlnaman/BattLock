#!/usr/bin/env python3
"""
Sanity checks for battlock_authentication.spdl (protocol v1).

Each variant is the model with ONE protection removed (or, for the
diagnostics, one documented change). A faithful model must report an attack
for every weakened variant; otherwise the passing claims of the real model
would be suspect. The variants are generated from the current model file by
exact text substitution, so they cannot drift from it.

Usage:
    python3 sanity_checks.py /path/to/scyther-mac     # or scyther-linux
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ANSI = re.compile(r"\x1b\[[0-9;]*m")

def mk(s, edits, name):
    for a, b in edits:
        if s.count(a) < 1:
            sys.exit(f'[{name}] pattern not found: {a[:60]}')
        s = s.replace(a, b)
    return s
VSIG = "{ h(AuthTag, Vehicle, Battery, Nv) }sk(K)"
BSIG = "{ h(AuthTag, Vehicle, Battery, Nv) }sk(Battery)"
VREC3 = "{ h(Battery, Mfr, Iss, Exp, pk(K)) }skCA(RootCA) );"
core = lambda s: re.sub(r'(send|recv)_([123])\(', r'\1_!\2(', s)
M = {
 "v0_transcript":      [(VSIG, "{ h(Nv) }sk(K)"), (BSIG, "{ h(Nv) }sk(Battery)")],
 "no_vehicle_in_sig":  [(VSIG, "{ h(AuthTag, Battery, Nv) }sk(K)"), (BSIG, "{ h(AuthTag, Battery, Nv) }sk(Battery)")],
 "no_battery_in_sig":  [(VSIG, "{ h(AuthTag, Vehicle, Nv) }sk(K)"), (BSIG, "{ h(AuthTag, Vehicle, Nv) }sk(Battery)")],
 "no_ca_check":        [("var Mfr, Iss, Exp: String;", "var Mfr, Iss, Exp: String;\n\t\tvar Junk: Ticket;"), (VREC3, "Junk );")],
 "cert_no_pk_binding": [(VREC3, "{ h(Battery, Mfr, Iss, Exp) }skCA(RootCA) );"),
                        ("{ h(Battery, TESLA, IssueDate, ExpiryDate, pk(Battery)) }skCA(RootCA) );",
                         "{ h(Battery, TESLA, IssueDate, ExpiryDate) }skCA(RootCA) );")],
 "no_sig_check":       [("var Mfr, Iss, Exp: String;", "var Mfr, Iss, Exp: String;\n\t\tvar Sig: Ticket;"),
                        ("recv_5(Battery, Vehicle, " + VSIG + " );", "recv_5(Battery, Vehicle, Sig );")],
 "no_id_check":        [("var Mfr, Iss, Exp: String;", "var Mfr, Iss, Exp: String;\n\t\tvar Bc: Ticket;"),
                        ("recv_2(Battery, Vehicle, Battery);", "recv_!2(Battery, Vehicle, Bc);"),
                        ("send_2(Battery, Vehicle, Battery);", "send_!2(Battery, Vehicle, Battery);"),
                        ("recv_3(Battery, Vehicle, Battery, Mfr, Iss, Exp, pk(K),\n\t\t       { h(Battery, Mfr, Iss, Exp, pk(K)) }skCA(RootCA) );",
                         "recv_!3(Battery, Vehicle, Bc, Mfr, Iss, Exp, pk(K),\n\t\t       { h(Bc, Mfr, Iss, Exp, pk(K)) }skCA(RootCA) );"),
                        ("send_3(Battery, Vehicle,", "send_!3(Battery, Vehicle,"),
                        (VSIG, "{ h(AuthTag, Vehicle, Bc, Nv) }sk(K)")],
 "leaked_ca_key":      [("secret skCA: Function;", "const skCA: Function;")],
}
STATIC = [("fresh Nv: Nonce;              /* ECCX08.random(current_nonce, 32)    */", "var Dummy: Nonce;"),
          ("send_4(Vehicle, Battery, Vehicle, Nv);", "send_4(Vehicle, Battery, Vehicle, AuthReq);"),
          (VSIG, "{ h(AuthTag, Vehicle, Battery, AuthReq) }sk(K)"),
          ("claim_V3(Vehicle, Commit, Battery, Vehicle, Battery, Nv);", "claim_V3(Vehicle, Commit, Battery, Vehicle, Battery, AuthReq);"),
          ("\t\tvar Nv: Nonce;\n", "\t\tvar Nv: String;\n")]

# Alternative design (NOT implemented): two-pass protocol in which the
# vehicle's request already carries vehicle_id and the nonce, and the
# battery's id, certificate and signature form one response.
TWO_PASS = r"""hashfunction h;
usertype String;
const AuthReq, AuthOK, TESLA, IssueDate, ExpiryDate, AuthTag: String;
const RootCA: String;
const pkCA: Function;
secret skCA: Function;
inversekeys(pkCA, skCA);
protocol P(Vehicle, Battery)
{
  role Vehicle {
    fresh Nv: Nonce; var K: Ticket; var Mfr, Iss, Exp: String;
    send_1(Vehicle, Battery, AuthReq, Vehicle, Nv);
    recv_2(Battery, Vehicle, Battery, Battery, Mfr, Iss, Exp, pk(K), { h(Battery, Mfr, Iss, Exp, pk(K)) }skCA(RootCA), { h(AuthTag, Vehicle, Battery, Nv) }sk(K) );
    claim_V1(Vehicle, Alive); claim_V2(Vehicle, Weakagree); claim_V3(Vehicle, Commit, Battery, Vehicle, Battery, Nv);
    claim_V4(Vehicle, Niagree); claim_V5(Vehicle, Nisynch);
  }
  role Battery {
    var Nv: Nonce;
    recv_1(Vehicle, Battery, AuthReq, Vehicle, Nv);
    claim_B1(Battery, Running, Vehicle, Vehicle, Battery, Nv);
    send_2(Battery, Vehicle, Battery, Battery, TESLA, IssueDate, ExpiryDate, pk(Battery), { h(Battery, TESLA, IssueDate, ExpiryDate, pk(Battery)) }skCA(RootCA), { h(AuthTag, Vehicle, Battery, Nv) }sk(Battery) );
  }
}
"""

EXPECT = {
    "model (v1)":          "Alive Weakagree Commit Niagree ok; Nisynch FAIL (unbound preamble)",
    "v0_transcript":       "agreement FAIL (relay) -- the original weakness",
    "no_vehicle_in_sig":   "agreement FAIL (relay)",
    "no_battery_in_sig":   "agreement ok (battery id redundant with certificate key binding)",
    "no_ca_check":         "Alive FAIL (certificate substitution)",
    "cert_no_pk_binding":  "agreement FAIL (public-key substitution)",
    "no_sig_check":        "agreement FAIL (impersonation / response modification)",
    "no_id_check":         "Alive FAIL (another genuine battery accepted)",
    "leaked_ca_key":       "Alive FAIL, CA-key secrecy FAIL",
    "core":                "all ok incl. Nisynch (preamble excluded from synchronisation)",
    "core_static_nonce":   "Nisynch FAIL (replay of an old response)",
    "two_pass_alternative": "all ok incl. Nisynch",
}


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    scyther = sys.argv[1]
    base = open(os.path.join(HERE, "battlock_authentication.spdl")).read()
    variants = {"model (v1)": base}
    for n, e in M.items():
        variants[n] = mk(base, e, n)
    variants["core"] = mk(core(base), [], "core")
    variants["core_static_nonce"] = mk(core(base), STATIC, "core_static_nonce")
    variants["two_pass_alternative"] = TWO_PASS
    with tempfile.TemporaryDirectory() as d:
        for name, text in variants.items():
            path = os.path.join(d, re.sub(r"\W", "_", name) + ".spdl")
            open(path, "w").write(text)
            out = subprocess.run([scyther, "--unbounded", path],
                                 capture_output=True, text=True).stdout
            res = []
            for line in out.splitlines():
                f = line.split("\t")
                if len(f) >= 5 and f[0] == "claim":
                    status = ANSI.sub("", f[4])
                    res.append(f"{f[2].split('_')[0]}={status}")
            print(f"{name:22s} {' '.join(res)}")
            print(f"{'':22s} expected: {EXPECT[name]}")


if __name__ == "__main__":
    main()
