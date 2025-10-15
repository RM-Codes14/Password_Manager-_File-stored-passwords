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
        self.data_file = 