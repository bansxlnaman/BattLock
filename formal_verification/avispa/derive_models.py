#!/usr/bin/env python3
"""
Derive the secondary HLPSL models from battlock.hlpsl.

AVISPA back-ends stop at the first violated goal, so properties that the
protocol is NOT expected to provide are checked in separate files. Each one
is the baseline model with a minimal, auditable change:

  battlock_mutual.hlpsl     goal: does the battery authenticate the vehicle?
  battlock_telemetry.hlpsl  + first status message; goal: telemetry origin
  battlock_relay.hlpsl      + a session in which a rogue verifier i challenges b
  battlock_firmware.hlpsl   vehicle role replaced by the firmware CAN dispatch

Every substitution must match exactly once, so a drift from the baseline
fails loudly instead of producing a stale model.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = open(os.path.join(HERE, "battlock.hlpsl")).read()

SPEC_GOALS = """goal
  %% Battery authentication + replay resistance on the vehicle's nonce
  authentication_on battery_nv
  %% Certificate authenticity: the accepted public key is the battery's
  weak_authentication_on battery_cert
  %% Battery private key never leaks
  secrecy_of sec_skb
end goal"""

TITLE = "HLPSL model (SPECIFICATION level)"


def sub(s, old, new, name):
    n = s.count(old)
    if n != 1:
        sys.exit(f"[{name}] expected 1 match, got {n}:\n{old}")
    return s.replace(old, new)


def write(name, text):
    with open(os.path.join(HERE, name), "w") as f:
        f.write(text)
    print("wrote", name)


# --------------------------------------------------------------------------
def mutual():
    n = "mutual"
    s = sub(BASE, TITLE, "HLPSL model: MUTUAL AUTHENTICATION check\n"
            "%%\n%% Same protocol as battlock.hlpsl; only the goal changes: does the\n"
            "%% battery (which enters ACTIVE_SESSION on 0x103/0x105) authenticate the\n"
            "%% vehicle?  EXPECTED: UNSAFE -- the vehicle has no credential and the\n"
            "%% result / session-id frames carry no cryptographic protection.", n)
    s = sub(s, "     State' := 4 /\\ SND(ROk.SessId)\n                 /\\ request(V,B,battery_nv,Nv)",
            "     State' := 4 /\\ SND(ROk.SessId)\n                 /\\ request(V,B,battery_nv,Nv)\n"
            "                 /\\ witness(V,B,vehicle_session,ROk.SessId)", n)
    s = sub(s, "  3. State = 2 /\\ RCV(ROk.SessId) =|>\n     State' := 3",
            "  3. State = 2 /\\ RCV(ROk.SessId) =|>\n     State' := 3 /\\ wrequest(B,V,vehicle_session,ROk.SessId)", n)
    s = sub(s, "battery_nv, battery_cert, sec_skb : protocol_id",
            "battery_nv, battery_cert, sec_skb, vehicle_session : protocol_id", n)
    s = sub(s, SPEC_GOALS, "goal\n  %% Battery authenticates the vehicle's session acceptance\n"
            "  weak_authentication_on vehicle_session\nend goal", n)
    write("battlock_mutual.hlpsl", s)


# --------------------------------------------------------------------------
def telemetry():
    n = "telemetry"
    s = sub(BASE, TITLE, "HLPSL model: TELEMETRY AUTHENTICITY check\n"
            "%%\n%% Same protocol as battlock.hlpsl, extended with the first status message\n"
            "%% of ACTIVE_SESSION (0x200-0x202: counter, SOC, SOH, flags, voltage,\n"
            "%% current, temperature -- plaintext, no MAC, no session key).\n"
            "%% EXPECTED: UNSAFE -- telemetry is not bound to the handshake.", n)
    # vehicle
    s = sub(s, "              AReq, ROk, SessId : text,\n              SND, RCV   : channel (dy))\nplayed_by V",
            "              AReq, ROk, SessId, Cnt : text,\n              SND, RCV   : channel (dy))\nplayed_by V", n)
    s = sub(s, "        PKb           : public_key,\n        Nv            : text\n",
            "        PKb           : public_key,\n        Nv            : text,\n        Tel           : text\n", n)
    s = sub(s, "                 /\\ request(V,B,battery_nv,Nv)\nend role",
            "                 /\\ request(V,B,battery_nv,Nv)\n\n"
            "  %% ACTIVE_SESSION: status frames; only counter / range checks\n"
            "  5. State = 4 /\\ RCV(Cnt.Tel') =|>\n"
            "     State' := 5 /\\ wrequest(V,B,telemetry,Tel')\nend role", n)
    # battery
    s = sub(s, "              AReq, ROk, SessId : text,\n              SND, RCV   : channel (dy))\nplayed_by B",
            "              AReq, ROk, SessId, Cnt : text,\n              SND, RCV   : channel (dy))\nplayed_by B", n)
    s = sub(s, "  local State : nat,\n        Nv    : text\n",
            "  local State : nat,\n        Nv    : text,\n        Tel   : text\n", n)
    s = sub(s, "  3. State = 2 /\\ RCV(ROk.SessId) =|>\n     State' := 3",
            "  3. State = 2 /\\ RCV(ROk.SessId) =|>\n     State' := 3 /\\ Tel' := new() /\\ SND(Cnt.Tel')\n"
            "                 /\\ witness(B,V,telemetry,Tel')", n)
    # session / environment
    s = sub(s, "              AReq, ROk, SessId : text)\ndef=",
            "              AReq, ROk, SessId, Cnt : text)\ndef=", n)
    s = sub(s, "vehicle(V,B,PKca,H,AReq,ROk,SessId,SV,RV)", "vehicle(V,B,PKca,H,AReq,ROk,SessId,Cnt,SV,RV)", n)
    s = sub(s, "battery(B,V,PKb,PKca,Mid,Isd,Xpd,H,AReq,ROk,SessId,SB,RB)",
            "battery(B,V,PKb,PKca,Mid,Isd,Xpd,H,AReq,ROk,SessId,Cnt,SB,RB)", n)
    s = sub(s, "        authreq, resultok, sessid   : text,",
            "        authreq, resultok, sessid, cnt : text,", n)
    s = sub(s, "mid, isd, xpd, authreq, resultok, sessid,\n", "mid, isd, xpd, authreq, resultok, sessid, cnt,\n", n)
    s = s.replace("h,authreq,resultok,sessid)", "h,authreq,resultok,sessid,cnt)")
    s = sub(s, "battery_nv, battery_cert, sec_skb : protocol_id",
            "battery_nv, battery_cert, sec_skb, telemetry : protocol_id", n)
    s = sub(s, SPEC_GOALS, "goal\n  %% Vehicle authenticates the origin of accepted telemetry\n"
            "  weak_authentication_on telemetry\nend goal", n)
    write("battlock_telemetry.hlpsl", s)


# --------------------------------------------------------------------------
def relay():
    n = "relay"
    s = sub(BASE, TITLE, "HLPSL model: VERIFIER-BINDING / RELAY check\n"
            "%%\n%% Same protocol and goals as battlock.hlpsl, plus one session in which the\n"
            "%% honest battery b is challenged by a rogue verifier i (a relay device, or\n"
            "%% a vehicle under attacker control).  The signed digest H(Nv) names neither\n"
            "%% vehicle nor battery, so a signature obtained by i is valid for v.\n"
            "%% EXPECTED: UNSAFE on battery_nv (no agreement on the verifier).", n)
    s = sub(s, "    /\\ session(v,b,kb,kca,mid,isd,xpd,h,authreq,resultok,sessid)\nend role",
            "    /\\ session(v,b,kb,kca,mid,isd,xpd,h,authreq,resultok,sessid)\n"
            "    /\\ session(i,b,kb,kca,mid,isd,xpd,h,authreq,resultok,sessid)\nend role", n)
    write("battlock_relay.hlpsl", s)


# --------------------------------------------------------------------------
FW_VEHICLE = r'''role vehicle (V, B       : agent,
              PKca       : public_key,
              H          : hash_func,
              AReq, ROk, SessId : text,
              N0         : text,          %% current_nonce[] at boot (32 zero bytes)
              K0         : public_key,    %% cert_raw[] at boot (all zero: unusable key)
              SND, RCV   : channel (dy))
played_by V
def=
  local State         : nat,
        Bc            : agent,
        Mid, Isd, Xpd : text,
        Junk          : message,
        PKraw         : public_key,   %% cert_raw->public_key  (global)
        Nv            : text          %% current_nonce[]       (global)
  init  State := 0 /\ Nv := N0 /\ PKraw := K0
  transition

  %% DISCONNECTED: broadcast AUTH_REQUEST
  1. State = 0 /\ RCV(start) =|>
     State' := 1 /\ SND(AReq)

  %% 0x100 battery id frame (state bookkeeping only)
  2. State = 1 /\ RCV(B) =|>
     State' := 2

  %% 0x104 handler, ANY state.  memcpy(cert_raw, ...) runs before the check,
  %% so the received key is stored whether or not verification succeeds.
  %% (a) certificate verifies: CERT_VERIFIED, fresh nonce sent
  3. RCV(B.Mid'.Isd'.Xpd'.PKraw'.{H(B.Mid'.Isd'.Xpd'.PKraw')}_inv(PKca)) =|>
     State' := 3 /\ Nv' := new() /\ SND(Nv')
                 /\ wrequest(V,B,battery_cert,PKraw')

  %% (b) certificate rejected: state := DISCONNECTED, but cert_raw keeps the
  %%     rejected key and current_nonce keeps its previous value
  4. RCV(Bc'.Mid'.Isd'.Xpd'.PKraw'.Junk') =|>
     State' := 0

  %% 0x102 handler, ANY state (no check for CHALLENGE_SENT): verifies
  %% against cert_raw->public_key and current_nonce.
  5. RCV({H(Nv)}_inv(PKraw)) =|>
     State' := 5 /\ SND(ROk.SessId)
                 /\ request(V,B,battery_nv,Nv)
end role


'''


def firmware():
    n = "firmware"
    a = BASE.index("role vehicle (")
    b = BASE.index("role battery (")
    s = BASE[:a] + FW_VEHICLE + BASE[b:]
    s = sub(s, TITLE, "HLPSL model (FIRMWARE dispatch level)\n"
            "%%\n%% Identical to battlock.hlpsl except for the vehicle role, which reproduces\n"
            "%% the CAN dispatch of vehicle.ino loop():\n"
            "%%   * 0x104 (certificate) and 0x102 (signature) are handled in ANY state;\n"
            "%%   * cert_raw[] is overwritten BEFORE the certificate is verified and is\n"
            "%%     not cleared when verification fails;\n"
            "%%   * current_nonce[] is zero at boot and never invalidated after use.\n"
            "%% EXPECTED: UNSAFE (authentication without a CA-certified key).", n)
    s = sub(s, "%% The vehicle's steps are executed in the order of the BattLock state\n"
            "%% machine (DISCONNECTED -> HELLO_RECEIVED -> CERT_VERIFIED -> CHALLENGE_SENT\n"
            "%% -> AUTHENTICATED -> ACTIVE_SESSION).  The firmware does not enforce that\n"
            "%% order for every CAN handler; see battlock_firmware.hlpsl.\n",
            "%% Unlike battlock.hlpsl, the vehicle's certificate and signature handlers\n"
            "%% are NOT ordered by the state machine here (as in the firmware).\n", n)
    s = sub(s, "vehicle(V,B,PKca,H,AReq,ROk,SessId,SV,RV)", "vehicle(V,B,PKca,H,AReq,ROk,SessId,N0,K0,SV,RV)", n)
    s = sub(s, "              AReq, ROk, SessId : text)\ndef=",
            "              AReq, ROk, SessId : text,\n              N0         : text,\n"
            "              K0         : public_key)\ndef=", n)
    s = sub(s, "        kb, kca, ki                 : public_key,", "        kb, kca, ki, k0             : public_key,", n)
    s = sub(s, "        authreq, resultok, sessid   : text,", "        authreq, resultok, sessid, n0 : text,", n)
    s = sub(s, "mid, isd, xpd, authreq, resultok, sessid,\n", "mid, isd, xpd, authreq, resultok, sessid, n0, k0,\n", n)
    s = s.replace("h,authreq,resultok,sessid)", "h,authreq,resultok,sessid,n0,k0)")
    write("battlock_firmware.hlpsl", s)


if __name__ == "__main__":
    mutual()
    telemetry()
    relay()
    firmware()
