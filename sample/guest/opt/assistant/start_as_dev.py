"""Give up root, then become the program named on the command line."""

import os
import sys

os.setgroups([])
os.setgid(1000)
os.setuid(1000)
os.execvp(sys.argv[1], sys.argv[1:])
