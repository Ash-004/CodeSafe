import os
from dotenv import load_dotenv
import sys

# Load environment variables
load_dotenv(verbose=True)

# Check if environment variables are loaded
print(f"GITHUB_CLIENT_ID: {os.environ.get('GITHUB_CLIENT_ID')}")
print(f"GITHUB_CLIENT_SECRET: {os.environ.get('GITHUB_CLIENT_SECRET')}")
print(f"GITHUB_REDIRECT_URI: {os.environ.get('GITHUB_REDIRECT_URI')}")
print(f"FRONTEND_URL: {os.environ.get('FRONTEND_URL')}")
print(f"SECRET_KEY: {os.environ.get('SECRET_KEY')}")

# Check if .env file exists
if os.path.exists(".env"):
    print("\n.env file exists")
    with open(".env", "r") as f:
        print("\nContents of .env file:")
        for line in f:
            # Hide secrets
            if "SECRET" in line or "KEY" in line:
                parts = line.split("=", 1)
                if len(parts) > 1:
                    print(f"{parts[0]}=***HIDDEN***")
                else:
                    print(line.strip())
            else:
                print(line.strip())
else:
    print("\n.env file does not exist")

# Print working directory
print(f"\nCurrent working directory: {os.getcwd()}")
print(f"Python executable: {sys.executable}") 