import sqlite3
import sys

name = sys.argv[1]
cur = sqlite3.connect("dev.db").cursor()
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
