#!/usr/bin/env python3
"""Check the Forantis sealed forecasts in this repo (https://github.com/Forantis-com/Forantis-seals).
Python 3.8 or later, standard library only. Run it from anywhere:

  python verify.py                         the whole chain, every revealed flag, every timestamp file
  python verify.py reveals/<flag>.json     one flag: its proof, its seal and the chain; prints the two
                                           timestamp commands for that seal

Exit code 0 when everything checks, 1 when anything does not. The formats are in README.md."""
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
GENESIS = "0" * 64
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"


def canonical(x):
    """Keys sorted, no spaces, UTF-8: the same function the sealer uses."""
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha(b):
    return hashlib.sha256(b).digest()


def chain_value(e):
    if e["merkle_root"] is None:
        s = "forantis-seal-v1|%s|%d|%s|%s" % (e["prev"], e["n"], e["sealed_at"], e["sha256"])
    else:
        s = "forantis-seal-v2|%s|%d|%s|%s|%s|%d" % (e["prev"], e["n"], e["sealed_at"], e["sha256"],
                                                    e["merkle_root"], e["flags"])
    return sha(s.encode("ascii")).hex()


def fold(leaf, index, count, path):
    """Walk a Merkle proof up to the root: node = sha256(0x01 | left | right); a lone last node moves up as it is."""
    h, path = leaf, list(path)
    if not 0 <= index < count:
        return None
    while count > 1:
        if index % 2 == 1 or index + 1 < count:
            if not path:
                return None
            sib = bytes.fromhex(path.pop(0))
            h = sha(b"\x01" + sib + h) if index % 2 else sha(b"\x01" + h + sib)
        index, count = index // 2, (count + 1) // 2
    return None if path else h.hex()


def load_seals(bad):
    seals = []
    for p in (HERE / "seals").glob("*.json"):
        raw = p.read_bytes()
        e = json.loads(raw.decode("utf-8"))
        if canonical(e) != raw:
            bad.append("%s: not in canonical form" % p.name)
        seals.append((e, p))
    seals.sort(key=lambda t: t[0]["n"])
    prev = GENESIS
    for i, (e, p) in enumerate(seals, 1):
        if e["n"] != i:
            bad.append("%s: seal #%d where #%d was expected (a seal is missing)" % (p.name, e["n"], i))
        if e["prev"] != prev or chain_value(e) != e["chain"]:
            bad.append("%s: chain broken (the seal or one before it was changed)" % p.name)
        if i > 1 and e["sealed_at"] <= seals[i - 2][0]["sealed_at"]:
            bad.append("%s: not later than the seal before it" % p.name)
        prev = e["chain"]
    return seals


def timestamp_files(e, p, bad):
    """Light checks that the .ots and .tsr name this seal's bytes; the full checks are the two commands."""
    digest = sha(p.read_bytes())
    ots, tsr = p.with_name(p.name + ".ots"), p.with_name(p.stem + ".tsr")
    if ots.exists():
        b = ots.read_bytes()
        if not (b.startswith(OTS_MAGIC) and b[len(OTS_MAGIC):len(OTS_MAGIC) + 2] == b"\x01\x08"
                and b[len(OTS_MAGIC) + 2:len(OTS_MAGIC) + 34] == digest):
            bad.append("%s: is not an OpenTimestamps proof of %s" % (ots.name, p.name))
    t = tsr.read_bytes() if tsr.exists() else b""
    if t and digest not in t:
        bad.append("%s: is not a timestamp of %s" % (tsr.name, p.name))
    # The authority's pinned CA in tsa/ (README.md says where each came from), never the system store.
    ca = "tsa/sectigo.pem" if b"Sectigo" in t else "tsa/freetsa.pem -untrusted tsa/freetsa-tsa.pem"
    rel = lambda q: q.relative_to(HERE).as_posix()  # noqa: E731
    return [("ots verify %s" % rel(ots)) if ots.exists() else "(OpenTimestamps proof pending)",
            ("openssl ts -verify -data %s -in %s -CAfile %s" % (rel(p), rel(tsr), ca)) if t
            else "(RFC 3161 timestamp pending)"]


def check_reveal(path, by_file, bad):
    r = json.loads(path.read_text(encoding="utf-8"))
    flag, s, pr = r["flag"], r["seal"], r["proof"]
    e = by_file.get(s["file"])
    if e is None:
        bad.append("%s: its seal %s is not in this repo" % (path.name, s["file"]))
        return None
    if flag.get("flag_id") != r["flag_id"] or s["merkle_root"] != e["merkle_root"] or s["n"] != e["n"]:
        bad.append("%s: names a different flag or seal than it holds" % path.name)
    try:
        salt = bytes.fromhex(r.get("salt") or "")  # the flag's own 16 random bytes; anything else fails below
    except ValueError:
        salt = b""
    if len(salt) != 16 or e["merkle_root"] is None or fold(sha(b"\x00" + salt + canonical(flag)), pr["index"],
                                                           pr["leaves"], pr["path"]) != e["merkle_root"] \
            or pr["leaves"] != e["flags"]:
        bad.append("%s: proof FAILS: this flag, as written, was not in seal #%d" % (path.name, e["n"]))
    return r, e


def main(argv):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")  # a console that cannot show a buyer's name still runs
    bad = []
    seals = load_seals(bad)
    if not seals:
        print("No seals in %s/seals yet." % HERE)
        return 1
    by_file = {p.relative_to(HERE).as_posix(): e for e, p in seals}
    paths = {p.relative_to(HERE).as_posix(): p for e, p in seals}
    commands = {f: timestamp_files(e, paths[f], bad) for f, e in by_file.items()}
    if argv:
        got = check_reveal(pathlib.Path(argv[0]).resolve(), by_file, bad)
        if got and not bad:
            r, e = got
            f, out = r["flag"], r.get("outcome", {})
            print("OK  %s" % r["flag_id"])
            print("    buyer %s; expected call between %s and %s" % (f["buyer"]["name"], f["window"]["from"],
                                                                     f["window"]["to"]))
            print("    was in the forecast sealed %s (seal #%d); outcome now: %s" % (
                e["sealed_at"], e["n"], out.get("result", "not stated")))
            print("    seal chain intact up to #%d, chain value %s" % (seals[-1][0]["n"], seals[-1][0]["chain"]))
            print("Now prove the seal is as old as it says (run in %s):" % HERE)
            for c in commands[r["seal"]["file"]]:
                print("    " + c)
    else:
        reveals = sorted((HERE / "reveals").glob("*.json"))
        for p in reveals:
            check_reveal(p, by_file, bad)
        if not bad:
            print("OK  %d seals chain, newest #%d chain value %s" % (len(seals), seals[-1][0]["n"],
                                                                     seals[-1][0]["chain"]))
            print("OK  %d revealed flags each prove into their seal" % len(reveals))
            print("Timestamps for the newest seal (run in %s):" % HERE)
            for c in commands[seals[-1][1].relative_to(HERE).as_posix()]:
                print("    " + c)
    for b in bad:
        print("FAIL " + b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
