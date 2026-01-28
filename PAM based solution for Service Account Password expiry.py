## Service accounts expiries to resolve using PAM 
## platforms like CyberArk or HashiCorp Vault instead of hardcoding password
import requests
import time
from requests.auth import HTTPBasicAuth

# --- CONFIGURATION ---
CYBERARK_URL = "https://cyberark.example.com/AIMWebService/api/Accounts"
SAP_TOKEN_URL = "https://s4hana.company.internal/sap/opu/odata/sap/API_PRODUCT_SRV"
APP_ID = "MyPythonApp"
SAFE_NAME = "IT_Operations_Safe"
OBJECT_NAME = "SAP_SERVICE_ACCOUNT_01"

class SAPSessionManager:
    def __init__(self):
        self.session = requests.Session()
        self.username = None
        self.password = None
        self.csrf_token = None
        self.cookies = None

    def get_cyberark_credentials(self):
        """Fetches the latest credentials from CyberArk AIM/CCP."""
        print(">> [PAM] Fetching fresh credentials from Vault...")
        params = {
            'AppID': APP_ID,
            'Safe': SAFE_NAME,
            'Object': OBJECT_NAME
        }
        try:
            # In PROD, ensure verify='/path/to/cert'
            response = requests.get(CYBERARK_URL, params=params, verify=False)
            response.raise_for_status()
            data = response.json()
            return data.get('UserName'), data.get('Content')
        except Exception as e:
            print(f"!! [PAM] Critical Failure: {e}")
            raise

    def authenticate_sap(self):
        """Uses Vault creds to get a SAP Session Token & CSRF Token."""
        self.username, self.password = self.get_cyberark_credentials()
        
        print(">> [SAP] Authenticating with new credentials...")
        headers = {'x-csrf-token': 'Fetch'}
        
        response = self.session.get(
            SAP_TOKEN_URL, 
            auth=HTTPBasicAuth(self.username, self.password),
            headers=headers,
            verify=False # Adjust for Prod
        )
        
        if response.status_code == 200:
            self.csrf_token = response.headers.get('x-csrf-token')
            self.cookies = response.cookies
            print(">> [SAP] Authentication Successful. Token Acquired.")
        else:
            print(f"!! [SAP] Auth Failed: {response.status_code}")
            response.raise_for_status()

    def make_request(self, method, url, json_data=None):
        """
        The Smart Wrapper: Handles the request and retries on 401.
        """
        # 1. If we don't have a token yet, get one.
        if not self.csrf_token:
            self.authenticate_sap()

        # 2. Prepare headers with our cached token
        headers = {
            'x-csrf-token': self.csrf_token,
            'Content-Type': 'application/json'
        }

        # 3. Try the request
        print(f"Sending {method} to {url}...")
        response = self.session.request(
            method, 
            url, 
            headers=headers, 
            json=json_data, 
            cookies=self.cookies,
            verify=False
        )

        # 4. THE FIX: Handle Password Rotation (401 Unauthorized)
        if response.status_code == 401:
            print("!! [401 Error] Session expired or Password Rotated.")
            print(">> Initiating Auto-Recovery Protocol...")
            
            # Clear old session data
            self.csrf_token = None 
            
            # Re-authenticate (This pulls the NEW password from CyberArk)
            self.authenticate_sap()
            
            # Update headers with new token
            headers['x-csrf-token'] = self.csrf_token
            
            # Retry the original request
            print(">> Retrying original request...")
            response = self.session.request(
                method, 
                url, 
                headers=headers, 
                json=json_data, 
                cookies=self.cookies,
                verify=False
            )

        return response

# --- EXECUTION EXAMPLE ---
if __name__ == "__main__":
    # Initialize our smart manager
    sap_client = SAPSessionManager()

    # Make a request (it will auto-login first)
    # This simulates sending data to a LIMS or MES system
    payload = {"BatchID": "B123", "Status": "Released"}
    
    try:
        # We use our custom .make_request instead of requests.post
        resp = sap_client.make_request("POST", SAP_TOKEN_URL, json_data=payload)
        
        if resp.status_code in [200, 201]:
            print("Process Completed Successfully.")
        else:
            print(f"Process Failed: {resp.status_code}")
            
    except Exception as e:
        print(f"Fatal Error: {e}")
