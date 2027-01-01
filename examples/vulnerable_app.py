"""A deliberately insecure sample, used by the tests and by the README.

Nothing here should be run or copied. Each function below contains one pattern
that appsec-review is built to catch, and each one is followed by the same job
done the safe way, so a run over this file shows both what the rules fire on
and what they leave alone.
"""

import ast
import json
import sqlite3
import subprocess


# 1. eval() on a value that came from a caller.
def calculate(expression):
    return eval(expression)


def calculate_safe(expression):
    return ast.literal_eval(expression)


# 2. pickle on bytes that came off the wire.
def load_profile(blob):
    import pickle

    return pickle.loads(blob)


def load_profile_safe(blob):
    return json.loads(blob)


# 3. A command line handed to a shell.
def ping(host):
    return subprocess.run("ping -c 1 " + host, shell=True)


def ping_safe(host):
    return subprocess.run(["ping", "-c", "1", host])


# 4. SQL assembled from a value.
def find_user(connection, name):
    cursor = connection.cursor()
    cursor.execute("SELECT id FROM users WHERE name = '%s'" % name)
    return cursor.fetchone()


def find_user_safe(connection, name):
    cursor = connection.cursor()
    cursor.execute("SELECT id FROM users WHERE name = ?", (name,))
    return cursor.fetchone()


# 5. A shell command run through os.system().
def archive(path):
    import os

    os.system("tar -czf backup.tgz " + path)


def archive_safe(path):
    subprocess.run(["tar", "-czf", "backup.tgz", path])
