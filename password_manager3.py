import os 
import json
from getpass import getpass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet
import base64

class PasswordManager:
    def __init__(self , username , salt_file= "salt.key" ,data_files = "passwords.json"):

        self.username = username
        self.salt_file = f"{username}_{salt_file}"
        self.data_file = data_files
        self.salt = self._load_or_create_salt()
        self.key = self._generate_key()
        self.fernet = Fernet(self.key)
        self.passwords = self._load_passwords()

    def _load_or_create_salt(self):
        if os.path.exists(self.salt_file):
            with open(self.salt_file , "rb") as f:
                return f.read()
        else:
            salt = os.urandom(16)
            with open(self.salt_file , "wb") as f:
                f.write(salt)
            return salt          

    def _generate_key(self):
        password = getpass("Enter master password: ").encode()
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.salt,
            iterations=390000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password))
        return key
    
    def _load_passwords(self):
        if os.path.exists(self.data_file):
            with open(self.data_file , "r") as f:
                return json.load(f)
        return {}    
    
    def _save_passwords(self):
        with open(self.data_file , "w") as f:
            json.dump(self.passwords , f , indent= 4) 

    def add_password(self, website , plain_password):
        encrypted = self.fernet.encrypt(plain_password.encode()).decode()
        if self.username not in self.passwords:
            self.passwords[self.username] = {}
        self.passwords[self.username][website] = encrypted
        self._save_passwords()
        print(f"Password saved for {website} ")
        
    def view_passwords(self):
        if self.username not in self.passwords or not self.passwords[self.username] :
            print("No passwords saved yet!")
            return
        print(f"\nSaved passwords for {self.username}: ")
        for website , encrypted in self.passwords[self.username].items():
            try:
                decrypted = self.fernet.decrypt(encrypted.encode()).decode() 
                print(f"{website}: {decrypted}")
            except Exception:
                print (f"{website}: Wrong Master Passowrd or corruptes data")

def main():
    username = input("Enter your username: ")
    pm = PasswordManager(username)

    while True:
        print("\nOptions: ")
        print("1. Add New Password")
        print("2. View Saved Passwords")
        print("3. Exit")

        choice = input("Choose an option: ")
        if choice == "1":
            website = input("Enter Website Name: ")
            password = getpass("Enter password for this site: ")
            pm.add_password(website , password)
        elif choice == "2":
            pm.view_passwords()
        elif choice == "3":
            break
        else:
            print("Invalid Choice!")

if __name__ == "__main__":
    main()
    
