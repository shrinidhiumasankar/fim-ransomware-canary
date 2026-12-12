# -*- coding: utf-8 -*-
"""
Created on Wed Dec  9 18:08:25 2026

"""


import hashlib
import os
import json
import time
CANARY_FILE="~000_important_passwords.docx"

def get_file_sha256(filepath):

    with open(filepath,"rb") as f:
        file_hash=hashlib.sha256(f.read())
        
    return file_hash.hexdigest()
    
#check=get_file_sha256(r"Protected Vault\~000_important_passwords.docx")

#print(check)


def create_baseline(folder_path):
    baseline={}
    for filename in os.listdir(folder_path):
        filepath=os.path.join(folder_path, filename)
        
        if os.path.isfile(filepath):
            baseline[filename]={"hash":get_file_sha256(filepath),
                                "timestamp":os.path.getmtime(filepath)}
            
    with open("baseline.json","w") as base_file:
        json.dump(baseline, base_file, indent=4)
            
    print("Baseline created and saved to baseline.json!")
        
        
def monitor(folder_path):
    with open(r"baseline.json","r") as f:
        baseline=json.load(f)
    print("Monitoring started\n")
    alerted=set()
    while True:
        #Check baseline
        for filename, saved_data in baseline.items():
            filepath=os.path.join(folder_path,filename)
            if not os.path.exists(filepath):
                alert_key=f"DELETED: {filename}"
                if alert_key not in alerted:
                    if filename == CANARY_FILE:
                        print("Critical alarm! RANSOMWARE CANARY DELETED OR RENAMED")
                    else:
                        print(f"ALERT! File Deleted: {filename}")
                    alerted.add(alert_key)
            else:
                current_hash=get_file_sha256(filepath)
                current_time=os.path.getmtime(filepath)
                if current_hash!=saved_data["hash"] or current_time!=saved_data["timestamp"]:
                    alert_key=f"MODIFIED: {filename}:{current_hash}"
                    if alert_key not in alerted:
                        if filename==CANARY_FILE:
                            print("Critical alarm! RANSOMWARE CANARY TRIPPED")
                        else:
                            print(f"ALERT! File Modified: {filename}")
                        alerted.add(alert_key)
                    
                    
        #Check for unauthorised new files
        for filename in os.listdir(folder_path):
            filepath=os.path.join(folder_path,filename)
            if os.path.isfile(filepath) and filename not in baseline:
                alert_key=f"CREATED: {filename}"
                if alert_key not in alerted:
                    print(f"ALERT! Unauthorised New File Detected: {filename}")
                    alerted.add(alert_key)
                    
                    
        time.sleep(3)
                            
        

        
def main():
    
    folder="Protected Vault"
    print("1. Create New Baseline")
    print("2 Start Live Monitoring")
    choice=input("Choose an option (1 or 2): ")
    if choice=="1":
        create_baseline(folder)
    elif choice=="2":
        monitor(folder)
        
    else:
        print("Invalid Choice! ")
    
    
    
    
if __name__=="__main__":
    main()