#handles generating and loading the Key

from cryptography.fernet import Fernet
from pathlib import Path

def generate_key(path="my.key"):

    #create new key and save to path
    key = Fernet.generate_key()
    Path(path).write_bytes(key)

    print("key is generated and saved to:", path)
    return key

def load_key(path="my.key"):

    #load a key file and return key bytes

    key = Path(path).read_bytes()
    return key
if __name__ == "__main__":
    generate_key()