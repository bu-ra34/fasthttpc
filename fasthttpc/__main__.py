"""``python -m fasthttpc profiles``: profiller güncel tarayıcıların gerisinde mi?"""
from __future__ import annotations

import sys

from .profile_check import main

if __name__ == "__main__":
    if sys.argv[1:] != ["profiles"]:
        sys.exit("usage: python -m fasthttpc profiles")
    sys.exit(main())
