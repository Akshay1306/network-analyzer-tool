# Enhanced Configuration Parser for Cisco Devices
# Handles more realistic Cisco configurations

import re
import ipaddress
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, field

@dataclass
class EnhancedInterface:
    """Enhanced interface with more Cisco-specific details"""
    name: str
    ip_address: str = ""
    subnet_mask: str = ""
    network: Optional[ipaddress.IPv4Network] = None
    vlan: int = 0
    bandwidth: int = 0  # in kbps
    mtu: int = 1500
    status: str = "administratively down"
    protocol_status: str = "down"
    description: str = ""
    switchport_mode: str = ""  # access, trunk, etc.
    allowed_vlans: List[int] = field(default_factory=list)
    native_vlan: int = 1

@dataclass 
class RoutingEntry:
    """Represents a routing table entry"""
    network: str
    next_hop: str
    interface: str
    protocol: str
    metric: int = 0

@dataclass
class EnhancedDevice:
    """Enhanced network device with more details"""
    name: str
    device_type: str
    model: str = ""
    ios_version: str = ""
    interfaces: Dict[str, EnhancedInterface] = field(default_factory=dict)
    routing_protocol: str = ""
    routing_table: List[RoutingEntry] = field(default_factory=list)
    vlans: Dict[int, str] = field(default_factory=dict)  # vlan_id: name
    spanning_tree_mode: str = ""
    config_file_path: str = ""

class EnhancedConfigParser:
    """Enhanced parser for realistic Cisco configurations"""
    
    def __init__(self):
        self.devices = {}
        self.debug = True
    
    def parse_cisco_config(self, config_file_path: str) -> EnhancedDevice:
        """Parse enhanced Cisco configuration"""
        try:
            with open(config_file_path, 'r', encoding='utf-8', errors='ignore') as file:
                config_content = file.read()
            
            if self.debug:
                print(f"📄 Parsing {config_file_path}")
            
            # Create device object
            device = EnhancedDevice(
                name=self._extract_hostname(config_content),
                device_type=self._determine_device_type(config_content),
                model=self._extract_model(config_content),
                ios_version=self._extract_ios_version(config_content),
                config_file_path=config_file_path
            )
            
            # Parse different sections
            device.interfaces = self._parse_enhanced_interfaces(config_content)
            device.routing_protocol = self._parse_routing_protocol(config_content)
            device.vlans = self._parse_vlans(config_content)
            device.spanning_tree_mode = self._parse_spanning_tree(config_content)
            
            # Calculate networks for interfaces
            self._calculate_networks(device)
            
            if self.debug:
                print(f"✅ {device.name}: {len(device.interfaces)} interfaces, type: {device.device_type}")
            
            return device
            
        except Exception as e:
            print(f"❌ Error parsing {config_file_path}: {str(e)}")
            return None
    
    def _extract_hostname(self, config: str) -> str:
        """Extract device hostname"""
        patterns = [
            r'hostname\s+(\S+)',
            r'switchname\s+(\S+)',
            r'!\s*hostname\s+(\S+)'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, config, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return "Unknown_Device"
    
    def _extract_model(self, config: str) -> str:
        """Extract device model"""
        patterns = [
            r'cisco\s+(\S+)',
            r'!\s*cisco\s+(\S+)',
            r'version.*\n.*cisco\s+(\S+)',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, config, re.IGNORECASE | re.MULTILINE)
            if match:
                return match.group(1)
        
        return "Unknown"
    
    def _extract_ios_version(self, config: str) -> str:
        """Extract IOS version"""
        patterns = [
            r'version\s+(\d+\.\d+)',
            r'IOS.*Version\s+(\d+\.\d+\S*)',
            r'Software.*Version\s+(\d+\.\d+\S*)'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, config, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return "Unknown"
    
    def _determine_device_type(self, config: str) -> str:
        """Enhanced device type detection"""
        config_lower = config.lower()
        
        # Check for router indicators
        router_indicators = [
            'ip routing',
            'router ospf',
            'router bgp',
            'router eigrp',
            'interface serial',
            'interface tunnel',
            'ip route'
        ]
        
        # Check for switch indicators
        switch_indicators = [
            'spanning-tree',
            'switchport',
            'vlan database',
            'interface vlan',
            'vtp mode'
        ]
        
        router_score = sum(1 for indicator in router_indicators if indicator in config_lower)
        switch_score = sum(1 for indicator in switch_indicators if indicator in config_lower)
        
        if router_score > switch_score:
            return "router"
        elif switch_score > 0:
            return "switch"
        else:
            return "unknown"
    
    def _parse_enhanced_interfaces(self, config: str) -> Dict[str, EnhancedInterface]:
        """Parse interfaces with enhanced details"""
        interfaces = {}
        
        # Find all interface blocks
        interface_pattern = r'interface\s+(\S+)(.*?)(?=interface\s+|\Z)'
        interface_matches = re.findall(interface_pattern, config, re.DOTALL | re.IGNORECASE)
        
        for interface_name, interface_config in interface_matches:
            interface = EnhancedInterface(name=interface_name)
            
            # Parse interface configuration
            self._parse_interface_details(interface, interface_config)
            interfaces[interface_name] = interface
        
        return interfaces
    
    def _parse_interface_details(self, interface: EnhancedInterface, config: str):
        """Parse detailed interface configuration"""
        lines = config.strip().split('\n')
        
        for line in lines:
            line = line.strip()
            
            # IP address configuration
            if line.startswith('ip address'):
                parts = line.split()
                if len(parts) >= 4 and parts[2] != 'dhcp':
                    interface.ip_address = parts[2]
                    interface.subnet_mask = parts[3]
            
            # Interface status
            elif 'no shutdown' in line:
                interface.status = "up"
                interface.protocol_status = "up"
            elif line.startswith('shutdown'):
                interface.status = "administratively down"
            
            # Description
            elif line.startswith('description'):
                interface.description = ' '.join(line.split()[1:])
            
            # Bandwidth
            elif line.startswith('bandwidth'):
                try:
                    interface.bandwidth = int(line.split()[1])
                except:
                    pass
            
            # MTU
            elif 'mtu' in line:
                mtu_match = re.search(r'mtu\s+(\d+)', line)
                if mtu_match:
                    interface.mtu = int(mtu_match.group(1))
            
            # Switchport configuration
            elif line.startswith('switchport mode'):
                interface.switchport_mode = line.split()[-1]
            
            elif line.startswith('switchport access vlan'):
                try:
                    interface.vlan = int(line.split()[-1])
                except:
                    pass
            
            elif 'switchport trunk allowed vlan' in line:
                vlan_part = line.split('vlan')[-1].strip()
                interface.allowed_vlans = self._parse_vlan_list(vlan_part)
            
            elif 'switchport trunk native vlan' in line:
                try:
                    interface.native_vlan = int(line.split()[-1])
                except:
                    pass
    
    def _parse_vlan_list(self, vlan_string: str) -> List[int]:
        """Parse VLAN list (e.g., '1,2,5-10,20')"""
        vlans = []
        
        for part in vlan_string.split(','):
            part = part.strip()
            if '-' in part:
                start, end = map(int, part.split('-'))
                vlans.extend(range(start, end + 1))
            else:
                try:
                    vlans.append(int(part))
                except:
                    pass
        
        return vlans
    
    def _parse_routing_protocol(self, config: str) -> str:
        """Parse routing protocol with more details"""
        config_lower = config.lower()
        
        protocols = []
        
        if 'router ospf' in config_lower:
            protocols.append('OSPF')
        if 'router bgp' in config_lower:
            protocols.append('BGP')
        if 'router eigrp' in config_lower:
            protocols.append('EIGRP')
        if 'ip route' in config_lower:
            protocols.append('Static')
        
        return ', '.join(protocols) if protocols else 'None'
    
    def _parse_vlans(self, config: str) -> Dict[int, str]:
        """Parse VLAN definitions"""
        vlans = {}
        
        # Parse VLAN database format
        vlan_pattern = r'vlan\s+(\d+)\s+name\s+(\S+)'
        matches = re.findall(vlan_pattern, config, re.IGNORECASE)
        
        for vlan_id, vlan_name in matches:
            vlans[int(vlan_id)] = vlan_name
        
        # Parse interface vlan format
        int_vlan_pattern = r'interface\s+vlan(\d+)'
        int_matches = re.findall(int_vlan_pattern, config, re.IGNORECASE)
        
        for vlan_id in int_matches:
            if int(vlan_id) not in vlans:
                vlans[int(vlan_id)] = f"VLAN_{vlan_id}"
        
        return vlans
    
    def _parse_spanning_tree(self, config: str) -> str:
        """Parse spanning tree configuration"""
        if 'spanning-tree mode pvst' in config.lower():
            return 'PVST+'
        elif 'spanning-tree mode rapid-pvst' in config.lower():
            return 'Rapid PVST+'
        elif 'spanning-tree mode mst' in config.lower():
            return 'MST'
        elif 'spanning-tree' in config.lower():
            return 'STP'
        else:
            return 'None'
    
    def _calculate_networks(self, device: EnhancedDevice):
        """Calculate network addresses for interfaces"""
        for interface in device.interfaces.values():
            if interface.ip_address and interface.subnet_mask:
                try:
                    network = ipaddress.IPv4Network(
                        f"{interface.ip_address}/{interface.subnet_mask}", 
                        strict=False
                    )
                    interface.network = network
                except:
                    pass

# Enhanced sample configurations for testing
def create_enhanced_sample_configs(config_dir: str):
    """Create more realistic sample configurations"""
    
    # Enhanced Router 1 configuration
    r1_config = """!
version 15.1
service timestamps debug datetime msec
service timestamps log datetime msec
no service password-encryption
!
hostname R1
!
boot-start-marker
boot-end-marker
!
enable secret 5 $1$xyz$abcdefghijklmnop
!
no aaa new-model
!
memory-size iomem 15
!
ip cef
no ipv6 cef
!
multilink bundle-name authenticated
!
interface FastEthernet0/0
 description Link to LAN Segment 1
 ip address 192.168.1.1 255.255.255.0
 bandwidth 100000
 duplex auto
 speed auto
 no shutdown
!
interface FastEthernet0/1
 description WAN Link to R2
 ip address 10.0.0.1 255.255.255.252
 bandwidth 10000
 duplex auto
 speed auto
 no shutdown
!
interface Serial0/0/0
 description Backup Link to R3
 ip address 172.16.1.1 255.255.255.252
 bandwidth 1544
 no shutdown
!
router ospf 1
 router-id 1.1.1.1
 log-adjacency-changes
 network 192.168.1.0 0.0.0.255 area 0
 network 10.0.0.0 0.0.0.3 area 0
 network 172.16.1.0 0.0.0.3 area 0
!
ip forward-protocol nd
!
no ip http server
no ip http secure-server
!
control-plane
!
line con 0
line aux 0
line vty 0 4
 login
!
end
"""

    # Enhanced Switch configuration
    sw1_config = """!
version 12.2
no service pad
service timestamps debug datetime msec
service timestamps log datetime msec
no service password-encryption
!
hostname SW1
!
boot-start-marker
boot-end-marker
!
enable secret 5 $1$xyz$abcdefghijklmnop
!
no aaa new-model
system mtu routing 1500
!
spanning-tree mode pvst
spanning-tree extend system-id
!
vlan internal allocation policy ascending
!
interface FastEthernet0/1
 description Connection to PC1
 switchport access vlan 10
 switchport mode access
 spanning-tree portfast
 no shutdown
!
interface FastEthernet0/2
 description Connection to PC2
 switchport access vlan 20
 switchport mode access
 spanning-tree portfast
 no shutdown
!
interface FastEthernet0/24
 description Trunk to Router R1
 switchport trunk native vlan 1
 switchport trunk allowed vlan 10,20,30
 switchport mode trunk
 no shutdown
!
interface GigabitEthernet0/1
 description Uplink to Core Switch
 switchport trunk allowed vlan all
 switchport mode trunk
 no shutdown
!
interface Vlan1
 ip address 192.168.1.10 255.255.255.0
 no shutdown
!
interface Vlan10
 description Data VLAN
 ip address 192.168.10.1 255.255.255.0
 no shutdown
!
interface Vlan20
 description Voice VLAN
 ip address 192.168.20.1 255.255.255.0
 no shutdown
!
ip default-gateway 192.168.1.1
!
line con 0
line vty 0 4
 login
line vty 5 15
 login
!
end
"""

    # Enhanced Router 2 with BGP
    r2_config = """!
version 15.1
!
hostname R2
!
interface FastEthernet0/0
 description LAN Interface
 ip address 192.168.2.1 255.255.255.0
 bandwidth 100000
 no shutdown
!
interface FastEthernet0/1
 description WAN Link to R1
 ip address 10.0.0.2 255.255.255.252
 bandwidth 10000
 no shutdown
!
interface Serial0/0/0
 description Internet Connection
 ip address 203.0.113.1 255.255.255.252
 bandwidth 2048
 no shutdown
!
router ospf 1
 router-id 2.2.2.2
 network 192.168.2.0 0.0.0.255 area 0
 network 10.0.0.0 0.0.0.3 area 0
 default-information originate
!
router bgp 65001
 bgp log-neighbor-changes
 neighbor 203.0.113.2 remote-as 65002
 neighbor 203.0.113.2 description ISP Connection
!
ip route 0.0.0.0 0.0.0.0 203.0.113.2
!
end
"""
    
    # Write enhanced configurations
    import os
    
    configs = {
        "R1_config.dump": r1_config,
        "SW1_config.dump": sw1_config,
        "R2_config.dump": r2_config
    }
    
    for filename, content in configs.items():
        with open(os.path.join(config_dir, filename), "w") as f:
            f.write(content)
    
    print("✅ Created enhanced sample configurations with:")
    print("   • Router with OSPF and multiple interfaces")
    print("   • Switch with VLANs and trunk configuration")
    print("   • Router with BGP peering")