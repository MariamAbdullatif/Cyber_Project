#looks for all .enc files in a target folder and attempts to decrypt them
#using the .key file
# logs successes and failures, and prints a summary

import argparse
import logging
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from key_manager import load_key

def decrypt_folder(target_folder : Path, key_path: Path, delete_on_success=False):
    key = load_key(str(key_path)) #load key
    f = Fernet(key)               #Fernet object with our key

    enc_files = list(target_folder.rglob("*.enc"))
    if not enc_files:
        logging.info("No .enc files found in target folder: %s", target_folder)
        return
    
    success = 0
    failure = 0

    for enc in enc_files:
        try:
            data = enc.read_bytes()
            decrypted = f.decrypt(data)

            # if suffix == .enc change suffix tp "", else change file name to str and remove last 3 char (.enc)
            og_file_name= enc.with_suffix("") if enc.suffix == ".enc" else Path(str(enc)[:-4])

            recovered_path = og_file_name.with_name(og_file_name.name + ".recovered")
            recovered_path.write_bytes(decrypted)

            logging.info("Recovered plaintext: %s --> %s",enc,recovered_path)
            success+= 1
            if delete_on_success:
                enc.unlink()
        except InvalidToken:
            logging.error("Failed to decrypt (check key validity ?) : %s", enc)
            failure+= 1
        except Exception as e:
            logging.exception("Error processing file %s: %s",enc,e)
            failure+=1
    
    logging.info("Summary: %d successes , %d failures",success,failure)

def main():
    parser = argparse.ArgumentParser(description="Recover .enc files using a key file.")
    parser.add_argument("--target", "-t", required=True, help="Target folder to search for .enc files")
    parser.add_argument("--key", "-k", required=True, help="Path to the .key file")
    parser.add_argument("--delete", action="store_true", help="Delete .enc files after successful recovery")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s",     
    handlers=[logging.FileHandler("recovery_log.txt"),logging.StreamHandler()])
    
    target = Path(args.target)
    key = Path(args.key)

    if not target.exists():
        logging.error("Target folder does not exist: %s", target)
        return
    if not key.exists():
        logging.error("Key file does not exist: %s", key)
        return

    decrypt_folder(target, key, delete_on_success=args.delete)


if __name__ == "__main__":
    main()



