#!/usr/bin/env python3
"""
Debug script to test interface parsing
"""

import re
import os

def test_interface_parsing():
    """Test interface parsing on actual config files"""
    
    configs_dir = "configs"
    
    # Test with R1 config
    r1_path = os.path.join(configs_dir, "R1_config.dump")
    
    if not os.path.exists(r1_path):
        print("❌ R1_config.dump not found!")
        return
        
    with open(r1_path, 'r') as f:
        config = f.read()
        
    print("🔍 Testing Interface Parsing on R1")
    print("=" * 50)
    
    # Test the regex
    interface_blocks = re.findall(
        r'interface\s+(\S+)\s*\n((?:(?!\ninterface|\n!).*\n?)*)', 
        config, re.MULTILINE | re.IGNORECASE | re.DOTALL
    )
    
    print(f"Found {len(interface_blocks)} interfaces:")
    
    for i, (interface_name, interface_config) in enumerate(interface_blocks):
        print(f"\n--- Interface {i+1}: {interface_name} ---")
        print("Config:")
        print(interface_config[:200] + "..." if len(interface_config) > 200 else interface_config)
        
        # Test IP parsing
        ip_match = re.search(r'ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', interface_config, re.IGNORECASE)
        if ip_match:
            print(f"✅ IP: {ip_match.group(1)} Mask: {ip_match.group(2)}")
        else:
            print("❌ No IP found")
            
        # Test status
        if re.search(r'^\s*shutdown\s*$', interface_config, re.MULTILINE | re.IGNORECASE):
            print("❌ Status: administratively down")
        else:
            print("✅ Status: up")
            
    print("\n" + "=" * 50)
    print(f"Total interfaces detected: {len(interface_blocks)}")
    
    # Expected: Should find FastEthernet0/0, FastEthernet0/1, GigabitEthernet0/0
    expected_interfaces = ["FastEthernet0/0", "FastEthernet0/1", "GigabitEthernet0/0"]
    found_interfaces = [name for name, _ in interface_blocks]
    
    print(f"Expected: {expected_interfaces}")
    print(f"Found: {found_interfaces}")
    
    if len(found_interfaces) >= 3:
        print("✅ Interface parsing looks good!")
    else:
        print("❌ Interface parsing needs improvement")
        print("\nRaw config preview:")
        print(config[:500])

if __name__ == "__main__":
    test_interface_parsing()