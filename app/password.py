"""Replace a dashboard password from the command line, for when it is lost:

    docker exec patchwatch python -m app.password                  # new generated password for admin
    docker exec -it patchwatch python -m app.password --set        # type your own
    docker exec patchwatch python -m app.password --user sam       # for another account

Takes effect at once; no restart. If the account does not exist it is created as an admin, so this
always gets you back in. Only the salted hash is stored (<data>/auth.json).
"""
import getpass
import os
import sys

from . import auth


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    data_dir = os.environ.get("PW_DATA", "/data")
    env = os.environ.get("PW_AUTH", "").strip()
    user, typed = auth.USER, False
    while argv:
        arg = argv.pop(0)
        if arg == "--set":
            typed = True
        elif arg == "--user" and argv:
            user = argv.pop(0)
        else:
            print(__doc__.strip())
            return 2
    if env.lower() in auth.OFF:
        print("PW_AUTH=off is set in the environment, which turns the login off, so a password would not be used.\n"
              "Remove PW_AUTH from .env and recreate the container instead.", file=sys.stderr)
        return 1
    password = None
    if typed:
        password = getpass.getpass("New password: ")
        if len(password) < auth.MIN_PASSWORD:
            print(f"Use at least {auth.MIN_PASSWORD} characters.", file=sys.stderr)
            return 1
        if getpass.getpass("Again: ") != password:
            print("The two entries differ; nothing was changed.", file=sys.stderr)
            return 1
    store = auth.Auth(data_dir, "", bootstrap=False)
    try:
        existing = next((u for u in store.users() if u["name"].casefold() == user.casefold()), None)
        new = store.set_password(user, password) if existing else store.add_user(user, "admin", password)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    name = existing["name"] if existing else user
    if typed:
        print(f"Password changed. User: {name}")
    else:
        print(f"user:     {name}\npassword: {new}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
