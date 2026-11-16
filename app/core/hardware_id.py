import uuid
import hashlib
import os

def generate_hardware_key() -> str:
    """
    Generates a unique, short, and professional hardware key based on the server's network MAC address.
    Format: SD-HW-XXXX-XXXX-XXXX
    """
    try:
        # Get MAC address as a unique integer identifier for the physical server
        mac = uuid.getnode()
        # Convert it to a string and hash it to ensure consistent length and hide actual MAC
        mac_str = str(mac).encode('utf-8')
        hw_hash = hashlib.sha256(mac_str).hexdigest().upper()
        
        # Take chunks of the hash to create a professional looking 16-character key
        part1 = hw_hash[0:4]
        part2 = hw_hash[4:8]
        part3 = hw_hash[8:12]
        part4 = hw_hash[12:16]
        
        final_key = f"SD-HW-{part1}-{part2}-{part3}-{part4}"
        return final_key
        
    except Exception as e:
        print(f"Error generating HW key: {e}")
        # Fallback if MAC cannot be read
        return "SD-HW-ERRO-R000-0000-0000"

if __name__ == "__main__":
    key = generate_hardware_key()
    print("Generated Server Doctor Hardware Fingerprint:")
    print(key)
