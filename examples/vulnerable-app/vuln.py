# DO NOT DEPLOY — Intentionally vulnerable Python test fixture
import subprocess

db_password = "SuperSecretDbPassword123!"

def run(user_cmd, user_id):
    subprocess.run(f"echo {user_cmd}", shell=True)
    eval(user_cmd)
    return "SELECT * FROM orders WHERE id = " + user_id
