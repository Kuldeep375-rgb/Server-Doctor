#!/usr/bin/env python3
"""Issue Server Doctor licence keys (vendor tool, owner use only).

A licence key is an Ed25519-signed payload: company, tier, node limit
and expiry date. The master verifies the signature locally with the
public key embedded in app/core/license.py, so a key issued here works
fully offline — no licence server needs to be reachable.

The private signing key is NEVER stored in this repository. Pass it with
--key-file (path to a file holding the 64-hex-character seed) or with
--key-hex. The owner's key file is
~/workspace/goals/server-doctor-v2-build/license-vendor-private-key.pem
(keep it secret; never commit it, never include it in a handover archive).

Examples:
  # Issue a 10-node licence valid until 2027-11-16:
  python3 tools/make_license_key.py --company "Acme IT Services" \\
      --tier standard --max-nodes 10 --expires 2027-11-16 \\
      --key-file ~/workspace/goals/server-doctor-v2-build/license-vendor-private-key.pem

  # Generate a brand-new vendor keypair (rotation — reissue all keys after):
  python3 tools/make_license_key.py --new-keypair

The printed key is pasted into the product on the Register page
(/register) or the License page. An expired key is still accepted by the
product — it reports EXPIRED with a 30-day grace period and monitoring
keeps working — so reissuing a renewal is never urgent for monitoring.
"""
import argparse
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core import license as license_mod


def _read_seed(args) -> str:
    if args.key_hex:
        seed = args.key_hex.strip()
    elif args.key_file:
        with open(args.key_file, "r") as handle:
            seed = ""
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#"):
                    seed = line
                    break
    else:
        env_seed = os.getenv("SERVER_DOCTOR_LICENSE_SIGNING_KEY_HEX", "").strip()
        if env_seed:
            seed = env_seed
        else:
            raise SystemExit(
                "No signing key provided. Use --key-file, --key-hex, or the "
                "SERVER_DOCTOR_LICENSE_SIGNING_KEY_HEX environment variable."
            )
    if len(seed) != 64:
        raise SystemExit("Signing key must be 64 hex characters (32 bytes).")
    try:
        bytes.fromhex(seed)
    except ValueError:
        raise SystemExit("Signing key is not valid hex.")
    return seed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--new-keypair", action="store_true",
                        help="Generate a fresh vendor keypair and exit.")
    parser.add_argument("--company", default="",
                        help="Customer company name recorded in the key.")
    parser.add_argument("--tier", default="standard",
                        help="Tier name recorded in the key (default: standard).")
    parser.add_argument("--max-nodes", type=int, default=10,
                        help="Node limit (default: 10).")
    parser.add_argument("--expires", default="",
                        help="Expiry date YYYY-MM-DD (default: one year from today).")
    parser.add_argument("--issued", default="",
                        help="Issue date YYYY-MM-DD (default: today).")
    parser.add_argument("--key-file", default="",
                        help="File holding the vendor private seed (hex).")
    parser.add_argument("--key-hex", default="",
                        help="Vendor private seed as 64 hex characters.")
    args = parser.parse_args()

    if args.new_keypair:
        seed_hex, public_hex = license_mod.generate_keypair()
        print("New vendor keypair generated.")
        print("Private seed (STORE SECURELY, never commit):")
        print(seed_hex)
        print("Public key (put in app/core/license.py as VENDOR_PUBLIC_KEY_HEX):")
        print(public_hex)
        print("WARNING: rotating the vendor key invalidates every licence "
              "key signed with the old key. Reissue all customer keys.")
        return

    if not args.company.strip():
        raise SystemExit("--company is required to issue a licence key.")
    if args.max_nodes < 1 or args.max_nodes > 100000:
        raise SystemExit("--max-nodes must be between 1 and 100000.")
    today = datetime.date.today()
    expires = args.expires.strip() or (today + datetime.timedelta(days=365)).isoformat()
    if license_mod.parse_date(expires) is None:
        raise SystemExit("--expires must be a date like 2027-11-16.")
    issued = args.issued.strip() or today.isoformat()
    if license_mod.parse_date(issued) is None:
        raise SystemExit("--issued must be a date like 2026-11-16.")

    seed = _read_seed(args)
    payload = {
        "v": 1,
        "company": args.company.strip(),
        "tier": args.tier.strip() or "standard",
        "max_nodes": args.max_nodes,
        "expires": expires,
        "issued": issued,
    }
    key = license_mod.create_signed_key(payload, seed)
    check_payload, check_error = license_mod.verify_signed_key(key)
    if check_error is not None:
        raise SystemExit("Internal error: the issued key does not verify: %s"
                         % check_error)
    print("Licence key for %s (%s, %d nodes, expires %s):"
          % (payload["company"], payload["tier"], payload["max_nodes"],
             payload["expires"]))
    print(key)
    print("Verified locally before printing: signature valid, payload "
          "matches the request.")


if __name__ == "__main__":
    main()
