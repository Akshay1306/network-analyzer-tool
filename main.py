#!/usr/bin/env python3
"""
Enhanced Network Topology Analyzer Tool
Cisco Virtual Internship Program 2025

This tool provides comprehensive network topology analysis including:
- Cisco configuration parsing
- Network validation and issue detection  
- Topology visualization
- Performance optimization recommendations
"""

import os
import re
import json
import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Tuple, Any
from collections import defaultdict
import networkx as nx
import matplotlib.pyplot as plt
import matplotlib.patches as patches

@dataclass
class EnhancedInterface:
    """Enhanced interface with comprehensive Cisco-specific details"""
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
    duplex: str = "auto"
    speed: str = "auto"

@dataclass
class EnhancedDevice:
    """Enhanced device with comprehensive configuration details"""
    hostname: str
    device_type: str = "unknown"  # router, switch, firewall
    model: str = "Unknown"
    ios_version: str = "Unknown"
    interfaces: Dict[str, EnhancedInterface] = field(default_factory=dict)
    routing_protocols: List[str] = field(default_factory=list)
    vlans: Dict[int, str] = field(default_factory=dict)
    ospf_areas: Set[str] = field(default_factory=set)
    bgp_as: Optional[int] = None
    bgp_neighbors: List[str] = field(default_factory=list)
    static_routes: List[str] = field(default_factory=list)
    access_lists: List[str] = field(default_factory=list)
    spanning_tree_mode: str = ""
    management_ip: str = ""

@dataclass 
class ValidationIssue:
    """Represents a network configuration issue"""
    severity: str  # critical, warning, info
    category: str  # ip_addressing, vlan, topology, mtu, optimization
    device: str
    interface: str = ""
    description: str = ""
    recommendation: str = ""

class EnhancedConfigParser:
    """Advanced Cisco configuration parser with comprehensive feature support"""
    
    def __init__(self):
        self.devices: Dict[str, EnhancedDevice] = {}
        
    def parse_config_file(self, file_path: str) -> Optional[EnhancedDevice]:
        """Parse a Cisco configuration file with enhanced detection"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                config_content = f.read()
            
            device = self._parse_cisco_config(config_content)
            if device:
                self.devices[device.hostname] = device
                return device
                
        except Exception as e:
            print(f"⚠️  Error parsing {file_path}: {e}")
            return None
            
    def _parse_cisco_config(self, config: str) -> Optional[EnhancedDevice]:
        """Parse Cisco configuration with advanced pattern matching"""
        lines = [line.strip() for line in config.split('\n')]
        
        # Extract hostname
        hostname = "Unknown"
        hostname_match = re.search(r'^hostname\s+(\S+)', config, re.MULTILINE | re.IGNORECASE)
        if hostname_match:
            hostname = hostname_match.group(1)
            
        # Create device
        device = EnhancedDevice(hostname=hostname)
        
        # Parse version and model
        version_match = re.search(r'^version\s+(\S+)', config, re.MULTILINE | re.IGNORECASE)
        if version_match:
            device.ios_version = version_match.group(1)
            
        # Determine device type from configuration patterns
        device.device_type = self._determine_device_type(config)
        
        # Parse interfaces
        self._parse_interfaces(config, device)
        
        # Parse VLANs
        self._parse_vlans(config, device)
        
        # Parse routing protocols
        self._parse_routing_protocols(config, device)
        
        # Parse spanning tree
        self._parse_spanning_tree(config, device)
        
        return device
        
    def _determine_device_type(self, config: str) -> str:
        """Determine if device is router, switch, or other based on config"""
        if re.search(r'switchport', config, re.IGNORECASE):
            return "switch"
        elif re.search(r'router\s+(ospf|eigrp|bgp|rip)', config, re.IGNORECASE):
            return "router"
        elif re.search(r'ip\s+route', config, re.IGNORECASE):
            return "router"
        else:
            return "unknown"
            
    def _parse_interfaces(self, config: str, device: EnhancedDevice):
        """Parse interface configurations with comprehensive details"""
        # Updated regex to better capture interface blocks
        interface_blocks = re.findall(
            r'interface\s+(\S+)\s*\n((?:(?!\ninterface|\n!).*\n?)*)', 
            config, re.MULTILINE | re.IGNORECASE | re.DOTALL
        )
        
        for interface_name, interface_config in interface_blocks:
            interface = EnhancedInterface(name=interface_name)
            
            # Debug print to see what we're parsing
            # print(f"DEBUG: Parsing interface {interface_name}")
            # print(f"DEBUG: Config: {interface_config[:100]}...")
            
            # Parse IP address and subnet
            ip_match = re.search(r'ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', interface_config, re.IGNORECASE)
            if ip_match:
                interface.ip_address = ip_match.group(1)
                interface.subnet_mask = ip_match.group(2)
                try:
                    # Create network object
                    interface.network = ipaddress.IPv4Network(
                        f"{interface.ip_address}/{interface.subnet_mask}", strict=False
                    )
                except Exception as e:
                    # print(f"DEBUG: Network creation failed: {e}")
                    pass
                    
            # Parse description
            desc_match = re.search(r'description\s+(.+)', interface_config, re.IGNORECASE)
            if desc_match:
                interface.description = desc_match.group(1).strip()
                
            # Parse VLAN information
            vlan_match = re.search(r'switchport\s+access\s+vlan\s+(\d+)', interface_config, re.IGNORECASE)
            if vlan_match:
                interface.vlan = int(vlan_match.group(1))
                
            # Parse switchport mode
            mode_match = re.search(r'switchport\s+mode\s+(\S+)', interface_config, re.IGNORECASE)
            if mode_match:
                interface.switchport_mode = mode_match.group(1)
                
            # Parse trunk VLANs
            trunk_match = re.search(r'switchport\s+trunk\s+allowed\s+vlan\s+(.+)', interface_config, re.IGNORECASE)
            if trunk_match:
                vlan_list = trunk_match.group(1)
                try:
                    interface.allowed_vlans = [int(v.strip()) for v in vlan_list.split(',')]
                except:
                    pass
                    
            # Parse native VLAN
            native_match = re.search(r'switchport\s+trunk\s+native\s+vlan\s+(\d+)', interface_config, re.IGNORECASE)
            if native_match:
                interface.native_vlan = int(native_match.group(1))
                
            # Parse MTU
            mtu_match = re.search(r'mtu\s+(\d+)', interface_config, re.IGNORECASE)
            if mtu_match:
                interface.mtu = int(mtu_match.group(1))
                
            # Parse duplex and speed
            duplex_match = re.search(r'duplex\s+(\S+)', interface_config, re.IGNORECASE)
            if duplex_match:
                interface.duplex = duplex_match.group(1)
                
            speed_match = re.search(r'speed\s+(\S+)', interface_config, re.IGNORECASE)
            if speed_match:
                interface.speed = speed_match.group(1)
                
            # Determine interface status
            if re.search(r'shutdown', interface_config, re.IGNORECASE):
                interface.status = "administratively down"
            else:
                interface.status = "up"
                
            device.interfaces[interface_name] = interface
            
    def _parse_vlans(self, config: str, device: EnhancedDevice):
        """Parse VLAN configurations"""
        vlan_blocks = re.findall(
            r'vlan\s+(\d+)\s*\n((?:(?!\nvlan).*\n?)*)', 
            config, re.MULTILINE | re.IGNORECASE
        )
        
        for vlan_id, vlan_config in vlan_blocks:
            vlan_id = int(vlan_id)
            name_match = re.search(r'name\s+(.+)', vlan_config, re.IGNORECASE)
            vlan_name = name_match.group(1).strip() if name_match else f"VLAN{vlan_id:04d}"
            device.vlans[vlan_id] = vlan_name
            
    def _parse_routing_protocols(self, config: str, device: EnhancedDevice):
        """Parse routing protocol configurations"""
        # OSPF
        ospf_match = re.search(r'router\s+ospf\s+(\d+)', config, re.IGNORECASE)
        if ospf_match:
            device.routing_protocols.append("OSPF")
            # Parse OSPF areas
            area_matches = re.findall(r'network\s+\S+\s+\S+\s+area\s+(\S+)', config, re.IGNORECASE)
            device.ospf_areas.update(area_matches)
            
        # BGP
        bgp_match = re.search(r'router\s+bgp\s+(\d+)', config, re.IGNORECASE)
        if bgp_match:
            device.routing_protocols.append("BGP")
            device.bgp_as = int(bgp_match.group(1))
            # Parse BGP neighbors
            neighbor_matches = re.findall(r'neighbor\s+(\S+)\s+remote-as', config, re.IGNORECASE)
            device.bgp_neighbors.extend(neighbor_matches)
            
        # EIGRP
        eigrp_match = re.search(r'router\s+eigrp\s+(\d+)', config, re.IGNORECASE)
        if eigrp_match:
            device.routing_protocols.append("EIGRP")
            
        # Static routes
        static_routes = re.findall(r'ip\s+route\s+.+', config, re.IGNORECASE)
        device.static_routes.extend(static_routes)
        
    def _parse_spanning_tree(self, config: str, device: EnhancedDevice):
        """Parse spanning tree configuration"""
        stp_match = re.search(r'spanning-tree\s+mode\s+(\S+)', config, re.IGNORECASE)
        if stp_match:
            device.spanning_tree_mode = stp_match.group(1)

class EnhancedNetworkValidator:
    """Advanced network validation with comprehensive issue detection"""
    
    def __init__(self):
        self.issues: List[ValidationIssue] = []
        
    def validate_network(self, devices: Dict[str, EnhancedDevice]) -> List[ValidationIssue]:
        """Run comprehensive network validation"""
        self.issues = []
        
        print("🔍 Running comprehensive network validation...")
        print("  📍 Checking IP addressing...")
        self._validate_ip_addressing(devices)
        
        print("  🏷️  Checking VLAN configuration...")
        self._validate_vlan_configuration(devices)
        
        print("  🕸️  Checking network topology...")
        self._validate_topology(devices)
        
        print("  📏 Checking MTU consistency...")
        self._validate_mtu_consistency(devices)
        
        print("  ⚡ Checking optimization opportunities...")
        self._check_optimization_opportunities(devices)
        
        return self.issues
        
    def _validate_ip_addressing(self, devices: Dict[str, EnhancedDevice]):
        """Validate IP addressing for conflicts and issues"""
        used_ips = {}
        
        for device_name, device in devices.items():
            for interface_name, interface in device.interfaces.items():
                if interface.ip_address and interface.ip_address != "":
                    if interface.ip_address in used_ips:
                        self.issues.append(ValidationIssue(
                            severity="critical",
                            category="ip_addressing",
                            device=device_name,
                            interface=interface_name,
                            description=f"Duplicate IP address {interface.ip_address}",
                            recommendation=f"Change IP address on {device_name} {interface_name} or {used_ips[interface.ip_address]}"
                        ))
                    else:
                        used_ips[interface.ip_address] = f"{device_name} {interface_name}"
                        
    def _validate_vlan_configuration(self, devices: Dict[str, EnhancedDevice]):
        """Validate VLAN configurations"""
        for device_name, device in devices.items():
            if device.device_type == "switch":
                # Check for unused VLANs
                defined_vlans = set(device.vlans.keys())
                used_vlans = set()
                
                for interface in device.interfaces.values():
                    if interface.vlan > 0:
                        used_vlans.add(interface.vlan)
                    used_vlans.update(interface.allowed_vlans)
                    
                unused_vlans = defined_vlans - used_vlans
                if unused_vlans:
                    self.issues.append(ValidationIssue(
                        severity="warning",
                        category="vlan",
                        device=device_name,
                        description=f"Unused VLANs: {sorted(unused_vlans)}",
                        recommendation="Remove unused VLAN definitions to clean up configuration"
                    ))
                    
    def _validate_topology(self, devices: Dict[str, EnhancedDevice]):
        """Validate network topology"""
        for device_name, device in devices.items():
            active_interfaces = [i for i in device.interfaces.values() if i.status != "administratively down"]
            if len(active_interfaces) < 2 and device.device_type in ["router", "switch"]:
                self.issues.append(ValidationIssue(
                    severity="warning",
                    category="topology",
                    device=device_name,
                    description=f"Device has only {len(active_interfaces)} active interface(s)",
                    recommendation="Consider adding redundant connections for better availability"
                ))
                
    def _validate_mtu_consistency(self, devices: Dict[str, EnhancedDevice]):
        """Check for MTU mismatches"""
        network_mtus = defaultdict(set)
        
        for device_name, device in devices.items():
            for interface in device.interfaces.values():
                if interface.network:
                    network_mtus[str(interface.network)].add((interface.mtu, device_name, interface.name))
                    
        for network, mtu_info in network_mtus.items():
            mtus = {mtu for mtu, _, _ in mtu_info}
            if len(mtus) > 1:
                self.issues.append(ValidationIssue(
                    severity="warning",
                    category="mtu",
                    device="multiple",
                    description=f"MTU mismatch in network {network}: {mtus}",
                    recommendation="Ensure consistent MTU settings across the same network segment"
                ))
                
    def _check_optimization_opportunities(self, devices: Dict[str, EnhancedDevice]):
        """Identify optimization opportunities"""
        for device_name, device in devices.items():
            # Check for missing routing protocols
            if device.device_type == "router" and not device.routing_protocols:
                self.issues.append(ValidationIssue(
                    severity="info",
                    category="optimization",
                    device=device_name,
                    description="No routing protocols configured",
                    recommendation="Consider configuring OSPF, EIGRP, or BGP for dynamic routing"
                ))

class EnhancedTopologyBuilder:
    """Advanced network topology builder with enhanced visualization"""
    
    def __init__(self):
        self.graph = nx.Graph()
        
    def build_topology(self, devices: Dict[str, EnhancedDevice]) -> nx.Graph:
        """Build network topology graph with enhanced connection discovery"""
        self.graph.clear()
        
        # Add devices as nodes
        for device_name, device in devices.items():
            self.graph.add_node(
                device_name,
                device_type=device.device_type,
                model=device.model,
                ios_version=device.ios_version,
                interface_count=len(device.interfaces),
                routing_protocols=device.routing_protocols,
                vlans=len(device.vlans)
            )
            
        # Discover connections based on IP addressing
        self._discover_layer3_connections(devices)
        
        # Discover Layer 2 connections for switches
        self._discover_layer2_connections(devices)
        
        return self.graph
        
    def _discover_layer3_connections(self, devices: Dict[str, EnhancedDevice]):
        """Discover Layer 3 connections based on IP subnets"""
        subnet_devices = defaultdict(list)
        
        for device_name, device in devices.items():
            for interface_name, interface in device.interfaces.items():
                if interface.network and interface.status != "administratively down":
                    subnet_devices[str(interface.network)].append(
                        (device_name, interface_name, interface)
                    )
                    
        # Create edges for devices in the same subnet
        for subnet, device_list in subnet_devices.items():
            if len(device_list) > 1:
                for i in range(len(device_list)):
                    for j in range(i + 1, len(device_list)):
                        device1, int1, iface1 = device_list[i]
                        device2, int2, iface2 = device_list[j]
                        
                        self.graph.add_edge(
                            device1, device2,
                            connection_type="layer3",
                            subnet=subnet,
                            interface1=int1,
                            interface2=int2,
                            bandwidth1=iface1.bandwidth,
                            bandwidth2=iface2.bandwidth
                        )
                        
    def _discover_layer2_connections(self, devices: Dict[str, EnhancedDevice]):
        """Discover Layer 2 trunk connections"""
        for device_name, device in devices.items():
            if device.device_type == "switch":
                for interface_name, interface in device.interfaces.items():
                    if interface.switchport_mode == "trunk":
                        # This would require more sophisticated discovery
                        # For now, we'll mark as potential trunk connections
                        pass
                        
    def visualize_topology(self, devices: Dict[str, EnhancedDevice], issues: List[ValidationIssue]):
        """Create enhanced network topology visualization"""
        plt.figure(figsize=(14, 10))
        plt.title("Enhanced Network Topology Analysis", fontsize=16, fontweight='bold')
        
        # Use different layouts for better visualization
        try:
            pos = nx.spring_layout(self.graph, k=3, iterations=50)
        except:
            pos = nx.circular_layout(self.graph)
            
        # Draw nodes with different shapes and colors for device types
        device_colors = {
            'router': '#FF6B6B',
            'switch': '#4ECDC4', 
            'firewall': '#45B7D1',
            'unknown': '#FFA07A'
        }
        
        device_shapes = {
            'router': 's',  # square
            'switch': 'o',  # circle
            'firewall': '^', # triangle
            'unknown': 'D'   # diamond
        }
        
        for device_type in device_colors.keys():
            device_nodes = [node for node in self.graph.nodes() 
                          if devices.get(node, EnhancedDevice("")).device_type == device_type]
            if device_nodes:
                nx.draw_networkx_nodes(
                    self.graph, pos, 
                    nodelist=device_nodes,
                    node_color=device_colors[device_type],
                    node_shape=device_shapes[device_type],
                    node_size=1500,
                    alpha=0.8
                )
                
        # Draw edges with different styles
        edge_colors = []
        edge_styles = []
        for edge in self.graph.edges(data=True):
            if edge[2].get('connection_type') == 'layer3':
                edge_colors.append('#2E86AB')
                edge_styles.append('-')
            else:
                edge_colors.append('#A23B72')
                edge_styles.append('--')
                
        nx.draw_networkx_edges(
            self.graph, pos,
            edge_color=edge_colors,
            width=2,
            alpha=0.7
        )
        
        # Add labels
        nx.draw_networkx_labels(
            self.graph, pos,
            font_size=10,
            font_weight='bold',
            font_color='white'
        )
        
        # Add legend
        legend_elements = [
            patches.Patch(color='#FF6B6B', label='Router'),
            patches.Patch(color='#4ECDC4', label='Switch'),
            patches.Patch(color='#45B7D1', label='Firewall'),
            patches.Patch(color='#FFA07A', label='Unknown')
        ]
        plt.legend(handles=legend_elements, loc='upper right')
        
        plt.axis('off')
        plt.tight_layout()
        plt.show()

class EnhancedNetworkAnalyzer:
    """Main enhanced network analyzer class"""
    
    def __init__(self):
        self.parser = EnhancedConfigParser()
        self.validator = EnhancedNetworkValidator()
        self.topology_builder = EnhancedTopologyBuilder()
        
    def create_enhanced_sample_configs(self, configs_dir: str):
        """Create comprehensive sample configurations matching expected output"""
        
        # R1: Router with OSPF and multiple interfaces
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
enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
!
no aaa new-model
ethernet lmi ce
!
ip cef
no ipv6 cef
!
multilink bundle-name authenticated
!
redundancy
!
interface FastEthernet0/0
 description Connection to SW1
 ip address 192.168.1.1 255.255.255.0
 duplex auto
 speed auto
!
interface FastEthernet0/1
 description Connection to R2
 ip address 10.0.12.1 255.255.255.252
 duplex auto
 speed auto
!
interface GigabitEthernet0/0
 description Uplink to Core
 ip address 172.16.1.1 255.255.255.0
 duplex auto
 speed auto
!
router ospf 1
 log-adjacency-changes
 network 192.168.1.0 0.0.0.255 area 0
 network 10.0.12.0 0.0.0.3 area 0
 network 172.16.1.0 0.0.0.255 area 0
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

        # SW1: Switch with VLANs and trunk configuration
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
enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
!
no aaa new-model
system mtu routing 1500
ip subnet-zero
!
spanning-tree mode pvst
spanning-tree extend system-id
!
vlan internal allocation policy ascending
!
vlan 10
 name SALES
!
vlan 20
 name ENGINEERING  
!
vlan 30
 name MANAGEMENT
!
vlan 99
 name NATIVE
!
interface FastEthernet0/1
 description Access port for PC1
 switchport access vlan 10
 switchport mode access
 spanning-tree portfast
!
interface FastEthernet0/2
 description Access port for PC2
 switchport access vlan 20
 switchport mode access
 spanning-tree portfast
!
interface FastEthernet0/3
 description Access port for Server1
 switchport access vlan 30
 switchport mode access
 spanning-tree portfast
!
interface FastEthernet0/24
 description Trunk to R1
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,20,30,99
 switchport mode trunk
!
interface GigabitEthernet0/1
 description Uplink trunk
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,20,30,99
 switchport mode trunk
!
interface GigabitEthernet0/2
 description Backup trunk
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,20,30,99
 switchport mode trunk
!
interface Vlan99
 description Management VLAN
 ip address 192.168.99.10 255.255.255.0
!
ip default-gateway 192.168.99.1
!
line con 0
line vty 0 4
 login
line vty 5 15
 login
!
end
"""

        # R2: Router with BGP peering
        r2_config = """!
version 15.1
service timestamps debug datetime msec
service timestamps log datetime msec
no service password-encryption
!
hostname R2
!
boot-start-marker
boot-end-marker
!
enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
!
no aaa new-model
ethernet lmi ce
!
ip cef
no ipv6 cef
!
multilink bundle-name authenticated
!
redundancy
!
interface FastEthernet0/0
 description Connection to R1
 ip address 10.0.12.2 255.255.255.252
 duplex auto
 speed auto
!
interface FastEthernet0/1
 description Connection to R3
 ip address 10.0.23.1 255.255.255.252
 duplex auto
 speed auto
!
interface Serial0/0/0
 description WAN Connection to ISP
 ip address 203.0.113.1 255.255.255.252
 clock rate 2000000
!
router ospf 1
 log-adjacency-changes
 network 10.0.12.0 0.0.0.3 area 0
 network 10.0.23.0 0.0.0.3 area 0
!
router bgp 65001
 no synchronization
 bgp log-neighbor-changes
 neighbor 203.0.113.2 remote-as 65000
 neighbor 203.0.113.2 description ISP_CONNECTION
 no auto-summary
!
ip forward-protocol nd
ip route 0.0.0.0 0.0.0.0 203.0.113.2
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

        # R3: Backup router for redundancy
        r3_config = """!
version 15.1
service timestamps debug datetime msec
service timestamps log datetime msec
no service password-encryption
!
hostname R3
!
boot-start-marker
boot-end-marker
!
enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
!
no aaa new-model
ethernet lmi ce
!
ip cef
no ipv6 cef
!
multilink bundle-name authenticated
!
redundancy
!
interface FastEthernet0/0
 description Connection to R2
 ip address 10.0.23.2 255.255.255.252
 duplex auto
 speed auto
!
interface FastEthernet0/1
 description Backup LAN
 ip address 192.168.100.1 255.255.255.0
 duplex auto
 speed auto
!
interface Serial0/0/0
 description Backup WAN Connection
 ip address 203.0.114.1 255.255.255.252
 clock rate 1544000
!
router ospf 1
 log-adjacency-changes  
 network 10.0.23.0 0.0.0.3 area 0
 network 192.168.100.0 0.0.0.255 area 0
!
ip forward-protocol nd
ip route 0.0.0.0 0.0.0.0 Serial0/0/0 200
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

        # PROBLEM_DEVICE: Configuration with validation issues
        problem_config = """!
version 15.1
service timestamps debug datetime msec
service timestamps log datetime msec
no service password-encryption
!
hostname PROBLEM_DEVICE
!
boot-start-marker
boot-end-marker
!
enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
!
no aaa new-model
ethernet lmi ce
!
ip cef
no ipv6 cef
!
multilink bundle-name authenticated
!
redundancy
!
interface FastEthernet0/0
 description Duplicate IP - PROBLEM!
 ip address 192.168.1.1 255.255.255.0
 duplex auto
 speed auto
!
interface FastEthernet0/1
 description MTU Mismatch - PROBLEM!
 ip address 10.0.50.1 255.255.255.252
 mtu 1400
 duplex auto
 speed auto
!
interface GigabitEthernet0/0
 description Unused interface - PROBLEM!
 shutdown
!
! Missing routing protocol - PROBLEM!
! No OSPF or other routing configured
!
ip forward-protocol nd
!
! Duplicate VLAN issues would go here for switches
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

        # Create config files
        configs = {
            'R1_config.dump': r1_config,
            'SW1_config.dump': sw1_config, 
            'R2_config.dump': r2_config,
            'R3_config.dump': r3_config,
            'PROBLEM_DEVICE_config.dump': problem_config
        }
        
        created_count = 0
        for filename, config_content in configs.items():
            config_path = os.path.join(configs_dir, filename)
            try:
                with open(config_path, 'w', encoding='utf-8') as f:
                    f.write(config_content)
                created_count += 1
            except Exception as e:
                print(f"⚠️  Error creating {filename}: {e}")
                
        # Print the enhanced creation message
        print("📁 Created configs directory")
        print("✅ Created enhanced sample configurations with:")
        print("   • R1: Router with OSPF and multiple interfaces")
        print("   • SW1: Switch with VLANs and trunk configuration")
        print("   • R2: Router with BGP peering")
        print("   • R3: Backup router for redundancy")
        print("   • PROBLEM_DEVICE: Configuration with validation issues")
        print()
        
        return created_count
        
    def analyze_network(self, configs_dir: str) -> Dict[str, Any]:
        """Main network analysis function with enhanced reporting"""
        results = {
            'devices': {},
            'topology': None,
            'issues': [],
            'summary': {}
        }
        
        # Get configuration files
        config_files = [f for f in os.listdir(configs_dir) 
                       if f.endswith(('.dump', '.cfg', '.conf'))]
        
        if not config_files:
            self.create_enhanced_sample_configs(configs_dir)
            config_files = [f for f in os.listdir(configs_dir) 
                           if f.endswith(('.dump', '.cfg', '.conf'))]
        
        print(f"🔍 Analyzing configurations in {configs_dir}/")
        
        # Parse configuration files
        for config_file in config_files:
            config_path = os.path.join(configs_dir, config_file)
            print(f"📄 Parsing {config_path}")
            
            device = self.parser.parse_config_file(config_path)
            if device:
                interface_count = len([i for i in device.interfaces.values() 
                                     if i.status != "administratively down"])
                print(f"✅ {device.hostname}: {interface_count} interfaces, type: {device.device_type}")
                results['devices'][device.hostname] = device
        
        print(f"✅ Found {len(results['devices'])} devices")
        
        # Validate network configuration
        print("🔧 Running advanced validation...")
        results['issues'] = self.validator.validate_network(results['devices'])
        print(f"✅ Validation complete: {len(results['issues'])} issues found")
        
        # Build topology
        results['topology'] = self.topology_builder.build_topology(results['devices'])
        
        # Generate summary
        device_types = {}
        for device in results['devices'].values():
            device_types[device.device_type] = device_types.get(device.device_type, 0) + 1
            
        results['summary'] = {
            'total_devices': len(results['devices']),
            'device_types': device_types,
            'total_issues': len(results['issues']),
            'connections': results['topology'].number_of_edges()
        }
        
        return results
        
    def print_enhanced_results(self, results: Dict[str, Any]):
        """Print comprehensive analysis results"""
        print("=" * 60)
        print("📊 ENHANCED NETWORK ANALYSIS RESULTS")
        print("=" * 60)
        
        # Device Summary
        print("🖥️  Device Summary:")
        device_types = results['summary']['device_types']
        for device_type, count in device_types.items():
            type_name = device_type.capitalize() + "s" if count > 1 else device_type.capitalize()
            print(f"   • {type_name}: {count}")
        
        print()
        
        # Device Details
        print("📋 Device Details:")
        for device_name, device in results['devices'].items():
            active_interfaces = len([i for i in device.interfaces.values() 
                                   if i.status != "administratively down"])
            total_interfaces = len(device.interfaces)
            routing_info = ", ".join(device.routing_protocols) if device.routing_protocols else "Static"
            
            print(f"   • {device_name} ({device.device_type})")
            print(f"     - Model: {device.model}")
            print(f"     - IOS: {device.ios_version}")
            print(f"     - Interfaces: {active_interfaces}/{total_interfaces} active")
            print(f"     - Routing: {routing_info}")
            print(f"     - VLANs: {len(device.vlans)}")
        
        print()
        
        # Network Connections
        print(f"🔗 Network Connections: {results['summary']['connections']}")
        
        # Issues
        print(f"⚠️  Issues Found: {results['summary']['total_issues']}")
        if results['issues']:
            critical_issues = [i for i in results['issues'] if i.severity == "critical"]
            warning_issues = [i for i in results['issues'] if i.severity == "warning"]
            info_issues = [i for i in results['issues'] if i.severity == "info"]
            
            if critical_issues:
                print("   🚨 Critical Issues:")
                for issue in critical_issues:
                    print(f"     • {issue.device}: {issue.description}")
                    
            if warning_issues:
                print("   ⚠️  Warnings:")
                for issue in warning_issues:
                    print(f"     • {issue.device}: {issue.description}")
                    
            if info_issues:
                print("   ℹ️  Information:")
                for issue in info_issues:
                    print(f"     • {issue.device}: {issue.description}")
        else:
            print("   ✅ No issues detected!")
            
        print()
        print("🎉 Enhanced analysis complete!")
        
    def save_results(self, results: Dict[str, Any], output_file: str = "network_analysis.json"):
        """Save analysis results to JSON file"""
        # Convert objects to dictionaries for JSON serialization
        json_results = {
            'devices': {},
            'issues': [],
            'summary': results['summary'],
            'topology': {
                'nodes': list(results['topology'].nodes(data=True)),
                'edges': list(results['topology'].edges(data=True))
            }
        }
        
        # Convert devices to JSON-serializable format
        for device_name, device in results['devices'].items():
            json_results['devices'][device_name] = {
                'hostname': device.hostname,
                'device_type': device.device_type,
                'model': device.model,
                'ios_version': device.ios_version,
                'routing_protocols': device.routing_protocols,
                'vlans': device.vlans,
                'interfaces': {}
            }
            
            for int_name, interface in device.interfaces.items():
                json_results['devices'][device_name]['interfaces'][int_name] = {
                    'name': interface.name,
                    'ip_address': interface.ip_address,
                    'subnet_mask': interface.subnet_mask,
                    'vlan': interface.vlan,
                    'status': interface.status,
                    'description': interface.description
                }
        
        # Convert issues to JSON-serializable format
        for issue in results['issues']:
            json_results['issues'].append({
                'severity': issue.severity,
                'category': issue.category,
                'device': issue.device,
                'interface': issue.interface,
                'description': issue.description,
                'recommendation': issue.recommendation
            })
            
        try:
            with open(output_file, 'w') as f:
                json.dump(json_results, f, indent=2)
            print(f"💾 Results saved to {output_file}")
        except Exception as e:
            print(f"⚠️  Error saving results: {e}")

def main():
    """Main function to run the enhanced network analyzer"""
    print("🚀 Enhanced Network Topology Analyzer Tool")
    print("Cisco Virtual Internship Program 2025")
    print("=" * 50)
    
    # Setup
    configs_dir = "configs"
    
    # Ensure configs directory exists
    if not os.path.exists(configs_dir):
        os.makedirs(configs_dir)
        
    # Initialize analyzer
    analyzer = EnhancedNetworkAnalyzer()
    
    try:
        # Analyze network
        results = analyzer.analyze_network(configs_dir)
        
        # Print results
        analyzer.print_enhanced_results(results)
        
        # Print statistics
        print()
        print("📈 Processing Statistics:")
        print(f"📈 Processed {results['summary']['total_devices']} devices")
        print(f"🔗 Found {results['summary']['connections']} connections")
        print(f"⚠️  Identified {results['summary']['total_issues']} issues")
        
        # Save results
        analyzer.save_results(results)
        
        # Show topology visualization
        if results['devices']:
            print("\n🎨 Generating network topology visualization...")
            analyzer.topology_builder.visualize_topology(results['devices'], results['issues'])
        
    except Exception as e:
        print(f"❌ Error during analysis: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()