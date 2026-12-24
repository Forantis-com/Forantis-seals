# Forantis sealed forecasts

Forantis forecasts which public tenders in Finland will be called, before the call is published. This repository
lets anyone check that we did not change a forecast after the fact. You do not need to trust us, or this repository:
the proofs rest on Bitcoin and on an independent timestamp authority.

## What a seal is

Every morning our server publishes the day's forecast as one file. Right after, it takes the file's fingerprint
(SHA-256: change one character and the fingerprint is completely different) and writes a **seal**: the date, the
fingerprint, and the fingerprint of the seal before it. Each seal locks in every seal before it, like links in a chain.
The seals are in `seals/`, one per day.

## Why it cannot be backdated

Each seal is timestamped by two outsiders, normally within minutes of the run:

- **OpenTimestamps** puts its fingerprint into the Bitcoin blockchain (the `.ots` file). Once in a block, it proves the seal
  existed when that block was mined: nobody, us included, can have written it afterwards.
- A public **timestamp authority** (FreeTSA; when it does not answer, Sectigo's public server) signs the fingerprint
  with the time it received it (the `.tsr` file), in the RFC 3161 standard that any copy of OpenSSL checks.

So a seal cannot be dated earlier than its timestamps show, and an old seal cannot be changed without breaking the chain
and both timestamps.

**Trust the timestamp's date, not ours.** The first 15 seals got their timestamps late: those of 9 to 17 December 2026 on
21 December, and those of 18 to 22 December on 23 December. For them, the outside proof starts on the later date. A hit is
proved to be ahead of its call only when the timestamp is earlier than the call notice. For some of the first hits here it
is not. `index.json` has the time of every timestamp, and each reveal has the date of its call.

The seals before 21 December 2026 (version 1) hold a fingerprint of the whole day's file only, so a single forecast in them
cannot be checked here without showing forecasts that are still ahead. Single forecasts can be checked from the seal of
21 December on.

## What we reveal, and when

A forecast names a buyer and a window in which we expect its call. While the call is still ahead, the forecast is
what our customers pay for, so it stays private; the seal holds only a fingerprint of it. When the forecast **matures**
(the call is published, or the window passes without one) we publish it in `reveals/` with a short proof that it was
in a sealed file. Misses are revealed exactly like hits. A forecast is revealed as it stood in the first seal that
held it, so its date is the earliest date we can prove. Forecasts made after the outcome was already known are never
counted (we only reveal flags that were still ahead on the day of their first seal).

## Check one forecast in two minutes

1. Download this repository (green "Code" button, "Download ZIP") and unzip it. You need Python 3.8 or later.
2. Pick a file in `reveals/` and run, in the unzipped folder:

       python verify.py reveals/<the file>.json

   It prints the forecast (buyer, expected window), the date of the seal that held it, and whether its proof holds.
   Change any character of the flag in that file and run it again: the proof fails.
3. It also prints two commands. Run them to see the seal's date confirmed by outsiders:
   - `ots verify seals/<date>.json.ots` (install with `pip install opentimestamps-client`, or drop the `.ots` file
     on https://opentimestamps.org). "Pending" means the Bitcoin block is not there yet; it comes within hours.
   - `openssl ts -verify ...` (OpenSSL is on most computers). It should print `Verification: OK`. It checks the
     authority's signature, that the signer chains to the certificate in `tsa/` and may sign timestamps, and that the
     token is for this seal file. `tsa/` holds the same certificates our server checks every timestamp with before
     recording it. For full independence, compare them with the authorities' own (SHA-256 fingerprints):
     `tsa/freetsa.pem` is FreeTSA's root, https://freetsa.org/files/cacert.pem,
     `A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC`
     (`tsa/freetsa-tsa.pem` is its signing certificate, https://freetsa.org/files/tsa.crt, used only to build the
     chain); `tsa/sectigo.pem` is USERTrust RSA Certification Authority, the root Sectigo's timestamps chain to and
     one your computer's own list of trusted roots most likely holds,
     `E7:93:C9:B0:2F:D8:AA:13:E2:1C:31:22:8A:CC:B0:81:19:64:3B:74:9C:89:89:64:B1:74:6D:46:C3:D4:CB:D2`
     (`openssl x509 -in tsa/sectigo.pem -noout -fingerprint -sha256` prints it).

`python verify.py` with no file checks the whole chain and every revealed forecast. The newest chain value it prints
should equal the newest seal's on https://forantis.com/record.

## The exact formats

**Canonical JSON** (the bytes that get hashed): `json.dumps(x, sort_keys=True, separators=(",", ":"),
ensure_ascii=False, allow_nan=False)` encoded as UTF-8: keys sorted, no spaces, non-ASCII characters as UTF-8, numbers as
Python writes them.

**Seal file** `seals/<date>.json` (a second seal on the same date: `<date>-n<number>.json`): the canonical JSON of the
seal entry, with fields `n` (1, 2, 3 ...), `sealed_at` (UTC), `sha256` (hex SHA-256 of the forecast file's exact bytes),
`bytes`, `flags` (forecasts in the file), `prev` (the previous seal's `chain`; 64 zeros for the first), `chain` and
`merkle_root` (null on version 1 seals). The two timestamps are taken on exactly these bytes.

**Chain:**

    v1: chain = sha256("forantis-seal-v1|" + prev + "|" + n + "|" + sealed_at + "|" + sha256)
    v2: chain = sha256("forantis-seal-v2|" + prev + "|" + n + "|" + sealed_at + "|" + sha256 + "|"
                       + merkle_root + "|" + flags)

as lowercase hex of the SHA-256 of the ASCII string; `n` and `flags` in decimal. Version 1 seals came first; from the
first version 2 seal on, every seal is version 2, and the chain runs across both.

**Merkle root** over the forecasts of one file, in the file's order:

    leaf = sha256(0x00 || salt || canonical JSON of the forecast)
    node = sha256(0x01 || left || right)

`salt` is 16 random bytes per forecast (per flag id), made the first time the forecast is sealed and reused in every
later seal. We keep the salts private and publish a forecast's salt only with its reveal: without it, nobody can test a
guessed forecast against the hashes a proof shows, so a forecast still ahead stays private. Pair the hashes of each
level left to right; when a level has an odd count, its last hash moves up to the next level unchanged (it is not
paired with itself). The single hash left is the root. One forecast: its leaf. No forecasts: sha256 of zero bytes.
The 0x00 and 0x01 prefixes keep a leaf from ever passing as a node.

**Reveal** `reveals/<flag id>.json` (characters other than letters, digits, `.` and `-` written as `_` plus two hex
digits, so `:` is `_3a`): `flag` (the forecast exactly as sealed), `salt` (its 16 bytes, hex), `seal` (`n`, `file`, `sealed_at`, `merkle_root`),
`proof` (`index`: its position in the file from 0, `leaves`: forecasts in the file, `path`: the sibling hashes from the
leaf up, hex; which side each sits on follows from `index` and `leaves`; a level where the node moves up unpaired adds
nothing) and `outcome` (hit or miss, the call notice for a hit, the date of the check). `outcome` is not part of the
proof: a call is public, check it at its URL.

**Timestamps:** `<seal>.json.ots` is a standard OpenTimestamps proof of SHA-256 of the seal file (a random 16-byte
nonce appended, then SHA-256, submitted to the public calendars). `<seal>.tsr` is the RFC 3161 TimeStampResp from
https://freetsa.org/tsr, or from https://timestamp.sectigo.com when FreeTSA does not answer (`tsa_by` in `index.json`),
for SHA-256 of the seal file. A missing file means "pending": it is retried on the next run.

`index.json` lists every seal with its timestamp status, and the count of revealed hits and misses.
