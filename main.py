import re
import requests
import time
import pandas as pd
import os
from dotenv import load_dotenv

# <-- NEW: This line loads the hidden variables from your .env file
load_dotenv() 

def extract_ips(filepath):
    with open(filepath, 'r') as file:
        log_data = file.read()
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    return re.findall(ip_pattern, log_data)

def check_ip_threat(ip_address, api_key):
    url = 'https://api.abuseipdb.com/api/v2/check'
    headers = {
        'Accept': 'application/json',
        'Key': api_key
    }
    parameters = {'ipAddress': ip_address, 'maxAgeInDays': '90'}
    
    response = requests.get(url, headers=headers, params=parameters)
    
    if response.status_code == 200:
        data = response.json()
        return data['data']['abuseConfidenceScore']
    else:
        print(f"Error checking {ip_address}: Status Code {response.status_code}")
        return None

if __name__ == '__main__':
    # <-- NEW: This securely fetches the key from the .env file
    # Make sure you delete your actual key from this file!
    MY_API_KEY = os.getenv('API_KEY') 
    
    if not MY_API_KEY:
        print("Error: API Key not found. Please check your .env file.")
        exit()

    print("Scanning logs for IP addresses...")
    extracted_ips = extract_ips('sample_log.txt')
    unique_ips = set(extracted_ips)
    
    report_data = [] 

    print("\nChecking threat scores with AbuseIPDB...")
    for ip in unique_ips:
        score = check_ip_threat(ip, MY_API_KEY)
        
        if score is not None:
            status = "Suspicious" if score > 0 else "Safe"
            report_data.append({
                'IP_Address': ip,
                'Threat_Score': score,
                'Status': status
            })
            print(f"Processed {ip}...")
            
        time.sleep(1) 
        
    if report_data:
        df = pd.DataFrame(report_data)
        df.to_csv('security_report.csv', index=False)
        print("\nSuccess! Report saved as 'security_report.csv'")
    else:
        print("\nNo data to save.")