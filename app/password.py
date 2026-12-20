"""Replace the dashboard password from the command line, for when it is lost:

    docker exec patchwatch python -m app.password            # generate a new one and print it
    docker exec -it patchwatch python -m app.password --set  # type your own

Takes effect at once; no restart. Only the salted hash is stored (<data>/auth.json).
"""
import getpass
import os
import sys

from . import auth


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    data_dir = os.environ.get("PW_DATA", "/data")
    env = os.environ.get("PW_AUTH", "").strip()
    if argv not in ([], ["--set"]):
        print(__doc__.strip())
        return 2
    if env:
        what = "turns the login off" if env.lower() in auth.OFF else "sets the login"
        print(f"PW_AUTH is set in the environment and {what}, so a stored password would not be used.\n"
              "Change or remove PW_AUTH in .env and recreate the container instead.", file=sys.stderr)
        return 1
    if argv == ["--set"]:
        password = getpass.getpass("New password: ")
        if len(password) < 10:
            print("Use at least 10 characters.", file=sys.stderr)
            return 1
        if getpass.getpass("Again: ") != password:
            print("The two entries differ; nothing was changed.", file=sys.stderr)
            return 1
        auth.store(data_dir, password)
        print(f"Password changed. User: {auth.USER}")
    else:
        password = auth.generate()
        auth.store(data_dir, password)
        print(f"user:     {auth.USER}\npassword: {password}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
