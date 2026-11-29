import sys
from .cli import main

raise SystemExit(main(sys.argv[1:], sys.stdout, sys.stderr))
