#!/usr/bin/env python3
"""Build botocore-valid synthetic MSP + GovCloud + Commercial sample bundles."""
import json
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "samples" / "msp-demo"
OUT_DIR.mkdir(parents=True, exist_ok=True)

COLLECTED_AT = "2026-12-31T16:00:00Z"


def base_bundle(account_id, alias, partition, regions, global_data, regional_data, manifest=None):
    return {
        "schema": "aws-account-mapper-bundle/v1",
        "toolVersion": "0.1.0-beta",
        "accountId": account_id,
        "accountAlias": alias,
        "partition": partition,
        "collectedAt": COLLECTED_AT,
        "regions": regions,
        "global": global_data,
        "regional": regional_data,
        "manifest": manifest or [
            {"scope": "global", "service": "iam", "operation": "list-account-aliases", "status": "ok", "error": ""},
            {"scope": regions[0], "service": "ec2", "operation": "describe-vpcs", "status": "ok", "error": ""},
            {"scope": regions[0], "service": "ec2", "operation": "describe-transit-gateways", "status": "ok", "error": ""},
        ],
    }


def make_hub():
    reg = "us-gov-west-1"
    acct = "111111111111"
    tgw_id = "tgw-0111hub0000000001"
    insp_vpc = "vpc-0111insp000000001"
    egress_vpc = "vpc-0111egrs000000002"
    gwlb_arn = f"arn:aws-us-gov:elasticloadbalancing:{reg}:{acct}:loadbalancer/gwy/hub-inspect-gwlb/1111222233334444"
    svc_id = "vpce-svc-0111inspect0001"
    svc_name = f"com.amazonaws.vpce.{reg}.{svc_id}"

    regional = {
        reg: {
            "ec2": {
                "describe-vpcs": {
                    "Vpcs": [
                        {
                            "VpcId": insp_vpc,
                            "CidrBlock": "10.0.0.0/16",
                            "State": "available",
                            "OwnerId": acct,
                            "IsDefault": False,
                            "Tags": [{"Key": "Name", "Value": "hub-inspection-vpc"}, {"Key": "Role", "Value": "Inspection"}],
                        },
                        {
                            "VpcId": egress_vpc,
                            "CidrBlock": "10.1.0.0/16",
                            "State": "available",
                            "OwnerId": acct,
                            "IsDefault": False,
                            "Tags": [{"Key": "Name", "Value": "hub-egress-vpc"}, {"Key": "Role", "Value": "SharedEgress"}],
                        },
                    ]
                },
                "describe-subnets": {
                    "Subnets": [
                        {
                            "SubnetId": "subnet-0111inspfw1a",
                            "VpcId": insp_vpc,
                            "CidrBlock": "10.0.1.0/24",
                            "AvailabilityZone": f"{reg}a",
                            "OwnerId": acct,
                            "State": "available",
                            "MapPublicIpOnLaunch": False,
                            "Tags": [{"Key": "Name", "Value": "hub-fw-az1"}],
                        },
                        {
                            "SubnetId": "subnet-0111insptgw1a",
                            "VpcId": insp_vpc,
                            "CidrBlock": "10.0.2.0/24",
                            "AvailabilityZone": f"{reg}a",
                            "OwnerId": acct,
                            "State": "available",
                            "MapPublicIpOnLaunch": False,
                            "Tags": [{"Key": "Name", "Value": "hub-tgw-attach-az1"}],
                        },
                        {
                            "SubnetId": "subnet-0111egrspub1a",
                            "VpcId": egress_vpc,
                            "CidrBlock": "10.1.1.0/24",
                            "AvailabilityZone": f"{reg}a",
                            "OwnerId": acct,
                            "State": "available",
                            "MapPublicIpOnLaunch": True,
                            "Tags": [{"Key": "Name", "Value": "hub-egress-public-az1"}],
                        },
                        {
                            "SubnetId": "subnet-0111egrstgw1a",
                            "VpcId": egress_vpc,
                            "CidrBlock": "10.1.2.0/24",
                            "AvailabilityZone": f"{reg}a",
                            "OwnerId": acct,
                            "State": "available",
                            "MapPublicIpOnLaunch": False,
                            "Tags": [{"Key": "Name", "Value": "hub-egress-tgw-az1"}],
                        },
                    ]
                },
                "describe-route-tables": {
                    "RouteTables": [
                        {
                            "RouteTableId": "rtb-0111insptgw",
                            "VpcId": insp_vpc,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0111a", "RouteTableId": "rtb-0111insptgw", "SubnetId": "subnet-0111insptgw1a", "Main": False}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "vpce-0111gwlbe0001", "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "rtb-insp-tgw-to-gwlb"}],
                        },
                        {
                            "RouteTableId": "rtb-0111inspfw",
                            "VpcId": insp_vpc,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0111b", "RouteTableId": "rtb-0111inspfw", "SubnetId": "subnet-0111inspfw1a", "Main": True}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "TransitGatewayId": tgw_id, "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "rtb-insp-fw-to-tgw"}],
                        },
                        {
                            "RouteTableId": "rtb-0111egrspub",
                            "VpcId": egress_vpc,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0111c", "RouteTableId": "rtb-0111egrspub", "SubnetId": "subnet-0111egrspub1a", "Main": False}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.1.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0111egrs00001", "State": "active"},
                                {"DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": tgw_id, "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "rtb-egress-public"}],
                        },
                        {
                            "RouteTableId": "rtb-0111egrstgw",
                            "VpcId": egress_vpc,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0111d", "RouteTableId": "rtb-0111egrstgw", "SubnetId": "subnet-0111egrstgw1a", "Main": True}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.1.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-0111egrs00001", "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "rtb-egress-to-nat"}],
                        },
                    ]
                },
                "describe-internet-gateways": {
                    "InternetGateways": [
                        {
                            "InternetGatewayId": "igw-0111egrs00001",
                            "OwnerId": acct,
                            "Attachments": [{"VpcId": egress_vpc, "State": "available"}],
                            "Tags": [{"Key": "Name", "Value": "hub-egress-igw"}],
                        }
                    ]
                },
                "describe-egress-only-internet-gateways": {"EgressOnlyInternetGateways": []},
                "describe-nat-gateways": {
                    "NatGateways": [
                        {
                            "NatGatewayId": "nat-0111egrs00001",
                            "VpcId": egress_vpc,
                            "SubnetId": "subnet-0111egrspub1a",
                            "State": "available",
                            "ConnectivityType": "public",
                            "NatGatewayAddresses": [{"PublicIp": "192.0.2.10", "PrivateIp": "10.1.1.10"}],
                            "Tags": [{"Key": "Name", "Value": "hub-egress-nat-az1"}],
                        }
                    ]
                },
                "describe-vpc-peering-connections": {"VpcPeeringConnections": []},
                "describe-vpc-endpoints": {
                    "VpcEndpoints": [
                        {
                            "VpcEndpointId": "vpce-0111gwlbe0001",
                            "VpcEndpointType": "GatewayLoadBalancer",
                            "VpcId": insp_vpc,
                            "ServiceName": svc_name,
                            "State": "available",
                            "SubnetIds": ["subnet-0111insptgw1a"],
                            "OwnerId": acct,
                            "Tags": [{"Key": "Name", "Value": "hub-local-gwlbe-az1"}],
                        }
                    ]
                },
                "describe-vpc-endpoint-service-configurations": {
                    "ServiceConfigurations": [
                        {
                            "ServiceId": svc_id,
                            "ServiceName": svc_name,
                            "ServiceState": "Available",
                            "ServiceType": [{"ServiceType": "GatewayLoadBalancer"}],
                            "GatewayLoadBalancerArns": [gwlb_arn],
                            "AcceptanceRequired": False,
                            "Tags": [{"Key": "Name", "Value": "central-gwlb-inspection-svc"}],
                        }
                    ]
                },
                "describe-transit-gateways": {
                    "TransitGateways": [
                        {
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayArn": f"arn:aws-us-gov:ec2:{reg}:{acct}:transit-gateway/{tgw_id}",
                            "OwnerId": acct,
                            "State": "available",
                            "Description": "MSP Central GovCloud Transit Gateway",
                            "Options": {"AmazonSideAsn": 64512, "DefaultRouteTableAssociation": "disable"},
                            "Tags": [{"Key": "Name", "Value": "msp-central-tgw"}],
                        }
                    ]
                },
                "describe-transit-gateway-attachments": {
                    "TransitGatewayAttachments": [
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0111insp0001",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": acct,
                            "ResourceOwnerId": acct,
                            "ResourceType": "vpc",
                            "ResourceId": insp_vpc,
                            "State": "available",
                            "Association": {"TransitGatewayRouteTableId": "tgw-rtb-0111insp", "State": "associated"},
                            "Tags": [{"Key": "Name", "Value": "att-hub-inspection"}],
                        },
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0111egrs0002",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": acct,
                            "ResourceOwnerId": acct,
                            "ResourceType": "vpc",
                            "ResourceId": egress_vpc,
                            "State": "available",
                            "Association": {"TransitGatewayRouteTableId": "tgw-rtb-0111insp", "State": "associated"},
                            "Tags": [{"Key": "Name", "Value": "att-hub-egress"}],
                        },
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0222alpha0001",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": acct,
                            "ResourceOwnerId": "222222222222",
                            "ResourceType": "vpc",
                            "ResourceId": "vpc-0222alpha0000001",
                            "State": "available",
                            "Association": {"TransitGatewayRouteTableId": "tgw-rtb-0111spokes", "State": "associated"},
                            "Tags": [{"Key": "Name", "Value": "att-customer-alpha"}],
                        },
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0333beta0001",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": acct,
                            "ResourceOwnerId": "333333333333",
                            "ResourceType": "vpc",
                            "ResourceId": "vpc-0333beta00000001",
                            "State": "available",
                            "Association": {"TransitGatewayRouteTableId": "tgw-rtb-0111spokes", "State": "associated"},
                            "Tags": [{"Key": "Name", "Value": "att-customer-beta"}],
                        },
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0555unloaded",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": acct,
                            "ResourceOwnerId": "555555555555",
                            "ResourceType": "vpc",
                            "ResourceId": "vpc-0555ext000000001",
                            "State": "available",
                            "Association": {"TransitGatewayRouteTableId": "tgw-rtb-0111spokes", "State": "associated"},
                            "Tags": [{"Key": "Name", "Value": "att-partner-unloaded"}],
                        },
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0111vpn00001",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": acct,
                            "ResourceOwnerId": acct,
                            "ResourceType": "vpn",
                            "ResourceId": "vpn-0111onprem00001",
                            "State": "available",
                            "Association": {"TransitGatewayRouteTableId": "tgw-rtb-0111spokes", "State": "associated"},
                            "Tags": [{"Key": "Name", "Value": "att-onprem-vpn"}],
                        },
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0111dxgw0001",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": acct,
                            "ResourceOwnerId": acct,
                            "ResourceType": "direct-connect-gateway",
                            "ResourceId": "dxgw-0111hub0001",
                            "State": "available",
                            "Association": {"TransitGatewayRouteTableId": "tgw-rtb-0111spokes", "State": "associated"},
                            "Tags": [{"Key": "Name", "Value": "att-hub-dxgw"}],
                        },
                    ]
                },
                "describe-transit-gateway-vpc-attachments": {
                    "TransitGatewayVpcAttachments": [
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0111insp0001",
                            "TransitGatewayId": tgw_id,
                            "VpcId": insp_vpc,
                            "VpcOwnerId": acct,
                            "State": "available",
                            "SubnetIds": ["subnet-0111insptgw1a"],
                            "Options": {"DnsSupport": "enable", "Ipv6Support": "disable", "ApplianceModeSupport": "enable"},
                        },
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0111egrs0002",
                            "TransitGatewayId": tgw_id,
                            "VpcId": egress_vpc,
                            "VpcOwnerId": acct,
                            "State": "available",
                            "SubnetIds": ["subnet-0111egrstgw1a"],
                            "Options": {"DnsSupport": "enable", "Ipv6Support": "disable", "ApplianceModeSupport": "disable"},
                        },
                    ]
                },
                "describe-instances": {
                    "Instances": [
                        {
                            "InstanceId": "i-0111pavm1a000001",
                            "ImageId": "ami-0111pavm11000001",
                            "InstanceType": "c5n.2xlarge",
                            "VpcId": insp_vpc,
                            "SubnetId": "subnet-0111inspfw1a",
                            "SourceDestCheck": False,
                            "ProductCodes": [{"ProductCodeId": "6njl1pau431dv1qxipg63mvah", "ProductCodeType": "marketplace"}],
                            "State": "running",
                            "PrivateIpAddress": "10.0.1.11",
                            "Placement": {"AvailabilityZone": f"{reg}a"},
                            "NetworkInterfaces": [
                                {"NetworkInterfaceId": "eni-0111pavm1a-data", "SubnetId": "subnet-0111inspfw1a", "SourceDestCheck": False, "PrivateIpAddress": "10.0.1.11"}
                            ],
                            "Tags": [{"Key": "Name", "Value": "hub-gwlb-pavm-az1"}],
                        },
                        {
                            "InstanceId": "i-0111pavm1b000002",
                            "ImageId": "ami-0111pavm11000001",
                            "InstanceType": "c5n.2xlarge",
                            "VpcId": insp_vpc,
                            "SubnetId": "subnet-0111inspfw1a",
                            "SourceDestCheck": False,
                            "ProductCodes": [{"ProductCodeId": "6njl1pau431dv1qxipg63mvah", "ProductCodeType": "marketplace"}],
                            "State": "running",
                            "PrivateIpAddress": "10.0.1.12",
                            "Placement": {"AvailabilityZone": f"{reg}b"},
                            "NetworkInterfaces": [
                                {"NetworkInterfaceId": "eni-0111pavm1b-data", "SubnetId": "subnet-0111inspfw1a", "SourceDestCheck": False, "PrivateIpAddress": "10.0.1.12"}
                            ],
                            "Tags": [{"Key": "Name", "Value": "hub-gwlb-pavm-az2"}],
                        },
                    ]
                },
                "describe-images": {
                    "Images": [
                        {
                            "ImageId": "ami-0111pavm11000001",
                            "Name": "PA-VM-AWS-11.1.4-h1",
                            "Description": "Palo Alto Networks VM-Series Next-Generation Firewall",
                            "ProductCodes": [{"ProductCodeId": "6njl1pau431dv1qxipg63mvah", "ProductCodeType": "marketplace"}],
                            "ImageOwnerAlias": "aws-marketplace",
                        }
                    ]
                },
                "describe-security-groups": {
                    "SecurityGroups": [
                        {
                            "GroupId": "sg-0111hubfw000001",
                            "GroupName": "hub-gwlb-fw-sg",
                            "Description": "Allow GENEVE 6081 from GWLB",
                            "VpcId": insp_vpc,
                            "OwnerId": acct,
                            "IpPermissions": [
                                {"IpProtocol": "udp", "FromPort": 6081, "ToPort": 6081, "IpRanges": [{"CidrIp": "10.0.0.0/16", "Description": "GWLB GENEVE"}]}
                            ],
                            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                        }
                    ]
                },
                "describe-network-acls": {
                    "NetworkAcls": [
                        {
                            "NetworkAclId": "acl-0111insp000001",
                            "VpcId": insp_vpc,
                            "IsDefault": True,
                            "Associations": [{"NetworkAclAssociationId": "aclassoc-0111a", "NetworkAclId": "acl-0111insp000001", "SubnetId": "subnet-0111inspfw1a"}],
                            "Entries": [
                                {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": False, "CidrBlock": "0.0.0.0/0"},
                                {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": True, "CidrBlock": "0.0.0.0/0"},
                            ],
                        }
                    ]
                },
                "describe-transit-gateway-route-tables": {
                    "TransitGatewayRouteTables": [
                        {
                            "TransitGatewayRouteTableId": "tgw-rtb-0111spokes",
                            "TransitGatewayId": tgw_id,
                            "State": "available",
                            "Tags": [{"Key": "Name", "Value": "tgw-rtb-spokes-to-inspection"}],
                        },
                        {
                            "TransitGatewayRouteTableId": "tgw-rtb-0111insp",
                            "TransitGatewayId": tgw_id,
                            "State": "available",
                            "Tags": [{"Key": "Name", "Value": "tgw-rtb-post-inspection"}],
                        },
                    ]
                },
                "search-transit-gateway-routes": {
                    "tgw-rtb-0111spokes": {
                        "Routes": [
                            {
                                "DestinationCidrBlock": "0.0.0.0/0",
                                "Type": "static",
                                "State": "active",
                                "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "tgw-attach-0111insp0001", "ResourceId": insp_vpc, "ResourceType": "vpc"}],
                            }
                        ]
                    },
                    "tgw-rtb-0111insp": {
                        "Routes": [
                            {
                                "DestinationCidrBlock": "10.20.0.0/16",
                                "Type": "propagated",
                                "State": "active",
                                "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "tgw-attach-0222alpha0001", "ResourceId": "vpc-0222alpha0000001", "ResourceType": "vpc"}],
                            },
                            {
                                "DestinationCidrBlock": "10.30.0.0/16",
                                "Type": "propagated",
                                "State": "active",
                                "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "tgw-attach-0333beta0001", "ResourceId": "vpc-0333beta00000001", "ResourceType": "vpc"}],
                            },
                            {
                                "DestinationCidrBlock": "10.50.0.0/16",
                                "Type": "propagated",
                                "State": "active",
                                "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "tgw-attach-0555unloaded", "ResourceId": "vpc-0555ext000000001", "ResourceType": "vpc"}],
                            },
                            {
                                "DestinationCidrBlock": "172.16.0.0/12",
                                "Type": "propagated",
                                "State": "active",
                                "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "tgw-attach-0111dxgw0001", "ResourceId": "dxgw-0111hub0001", "ResourceType": "direct-connect-gateway"}],
                            },
                            {
                                "DestinationCidrBlock": "0.0.0.0/0",
                                "Type": "static",
                                "State": "active",
                                "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "tgw-attach-0111egrs0002", "ResourceId": egress_vpc, "ResourceType": "vpc"}],
                            },
                        ]
                    },
                },
                "describe-vpn-gateways": {"VpnGateways": []},
                "describe-customer-gateways": {
                    "CustomerGateways": [
                        {
                            "CustomerGatewayId": "cgw-0111onprem00001",
                            "State": "available",
                            "Type": "ipsec.1",
                            "IpAddress": "203.0.113.10",
                            "BgpAsn": "65010",
                            "Tags": [{"Key": "Name", "Value": "hq-datacenter-fw"}],
                        }
                    ]
                },
                "describe-vpn-connections": {
                    "VpnConnections": [
                        {
                            "VpnConnectionId": "vpn-0111onprem00001",
                            "State": "available",
                            "Type": "ipsec.1",
                            "CustomerGatewayId": "cgw-0111onprem00001",
                            "TransitGatewayId": tgw_id,
                            "Tags": [{"Key": "Name", "Value": "vpn-hq-to-hub-tgw"}],
                        }
                    ]
                },
            },
            "elbv2": {
                "describe-load-balancers": {
                    "LoadBalancers": [
                        {
                            "LoadBalancerArn": gwlb_arn,
                            "LoadBalancerName": "hub-inspect-gwlb",
                            "Type": "gateway",
                            "VpcId": insp_vpc,
                            "State": {"Code": "active"},
                            "AvailabilityZones": [{"ZoneName": f"{reg}a", "SubnetId": "subnet-0111inspfw1a"}],
                        }
                    ]
                },
                "describe-target-groups": {
                    "TargetGroups": [
                        {
                            "TargetGroupArn": f"arn:aws-us-gov:elasticloadbalancing:{reg}:{acct}:targetgroup/hub-fw-pool/1111222233334444",
                            "TargetGroupName": "hub-fw-pool",
                            "Protocol": "GENEVE",
                            "Port": 6081,
                            "VpcId": insp_vpc,
                            "TargetType": "ip",
                            "LoadBalancerArns": [gwlb_arn],
                        }
                    ]
                },
                "describe-target-health": {
                    f"arn:aws-us-gov:elasticloadbalancing:{reg}:{acct}:targetgroup/hub-fw-pool/1111222233334444": {
                        "TargetHealthDescriptions": [
                            {"Target": {"Id": "10.0.1.11", "Port": 6081}, "TargetHealth": {"State": "healthy"}},
                            {"Target": {"Id": "10.0.1.12", "Port": 6081}, "TargetHealth": {"State": "healthy"}},
                        ]
                    }
                },
            },
            "directconnect": {
                "describe-connections": {
                    "connections": [
                        {
                            "connectionId": "dxcon-0111hub001",
                            "connectionName": "hq-govcloud-dx-10g",
                            "connectionState": "available",
                            "region": reg,
                            "location": "EqSE2",
                            "bandwidth": "10Gbps",
                            "ownerAccount": acct,
                        }
                    ]
                },
                "describe-virtual-interfaces": {
                    "virtualInterfaces": [
                        {
                            "virtualInterfaceId": "dxvif-0111transit01",
                            "virtualInterfaceName": "hq-transit-vif",
                            "virtualInterfaceType": "transit",
                            "virtualInterfaceState": "available",
                            "connectionId": "dxcon-0111hub001",
                            "directConnectGatewayId": "dxgw-0111hub0001",
                            "asn": 65010,
                            "amazonSideAsn": 64512,
                            "ownerAccount": acct,
                        }
                    ]
                },
                "describe-direct-connect-gateways": {
                    "directConnectGateways": [
                        {
                            "directConnectGatewayId": "dxgw-0111hub0001",
                            "directConnectGatewayName": "msp-hub-dxgw",
                            "amazonSideAsn": 64512,
                            "ownerAccount": acct,
                            "directConnectGatewayState": "available",
                        }
                    ]
                },
                "describe-direct-connect-gateway-associations": {
                    "directConnectGatewayAssociations": [
                        {
                            "directConnectGatewayId": "dxgw-0111hub0001",
                            "directConnectGatewayOwnerAccount": acct,
                            "associationState": "associated",
                            "associatedGateway": {"id": tgw_id, "type": "transitGateway", "ownerAccount": acct, "region": reg},
                        }
                    ]
                },
            },
            "network-firewall": {
                "list-firewalls": {
                    "Firewalls": [
                        {"FirewallName": "hub-nfw-inspection", "FirewallArn": f"arn:aws-us-gov:network-firewall:{reg}:{acct}:firewall/hub-nfw-inspection"}
                    ]
                },
                "describe-firewall": {
                    "Firewalls": [
                        {
                            "Firewall": {
                                "FirewallName": "hub-nfw-inspection",
                                "FirewallArn": f"arn:aws-us-gov:network-firewall:{reg}:{acct}:firewall/hub-nfw-inspection",
                                "VpcId": insp_vpc,
                                "SubnetMappings": [{"SubnetId": "subnet-0111inspfw1a"}],
                            },
                            "FirewallStatus": {"Status": "READY"},
                        }
                    ]
                },
            },
            "ram": {
                "get-resource-shares": {
                    "resourceShares": [
                        {
                            "resourceShareArn": f"arn:aws-us-gov:ram:{reg}:{acct}:resource-share/share-tgw-0001",
                            "name": "msp-central-tgw-share",
                            "owningAccountId": acct,
                            "status": "ACTIVE",
                        }
                    ]
                },
                "get-resource-share-associations": {
                    "resourceShareAssociations": [
                        {"resourceShareArn": f"arn:aws-us-gov:ram:{reg}:{acct}:resource-share/share-tgw-0001", "associatedEntity": "222222222222", "associationType": "PRINCIPAL", "status": "ASSOCIATED"},
                        {"resourceShareArn": f"arn:aws-us-gov:ram:{reg}:{acct}:resource-share/share-tgw-0001", "associatedEntity": "333333333333", "associationType": "PRINCIPAL", "status": "ASSOCIATED"},
                        {"resourceShareArn": f"arn:aws-us-gov:ram:{reg}:{acct}:resource-share/share-tgw-0001", "associatedEntity": "555555555555", "associationType": "PRINCIPAL", "status": "ASSOCIATED"},
                        {"resourceShareArn": f"arn:aws-us-gov:ram:{reg}:{acct}:resource-share/share-tgw-0001", "associatedEntity": f"arn:aws-us-gov:ec2:{reg}:{acct}:transit-gateway/{tgw_id}", "associationType": "RESOURCE", "status": "ASSOCIATED"},
                    ]
                },
            },
        }
    }
    return base_bundle(
        acct,
        "msp-network-hub-gov",
        "aws-us-gov",
        [reg],
        {"iam": {"list-account-aliases": {"AccountAliases": ["msp-network-hub-gov"]}}},
        regional,
    )


def make_alpha():
    reg = "us-gov-west-1"
    acct = "222222222222"
    vpc_id = "vpc-0222alpha0000001"
    tgw_id = "tgw-0111hub0000000001"
    svc_name = f"com.amazonaws.vpce.{reg}.vpce-svc-0111inspect0001"

    regional = {
        reg: {
            "ec2": {
                "describe-vpcs": {
                    "Vpcs": [
                        {
                            "VpcId": vpc_id,
                            "CidrBlock": "10.20.0.0/16",
                            "State": "available",
                            "OwnerId": acct,
                            "IsDefault": False,
                            "Tags": [{"Key": "Name", "Value": "alpha-prod-vpc"}, {"Key": "Env", "Value": "Production"}],
                        }
                    ]
                },
                "describe-subnets": {
                    "Subnets": [
                        {"SubnetId": "subnet-0222pub1a", "VpcId": vpc_id, "CidrBlock": "10.20.1.0/24", "AvailabilityZone": f"{reg}a", "OwnerId": acct, "State": "available", "MapPublicIpOnLaunch": True, "Tags": [{"Key": "Name", "Value": "alpha-public-az1"}]},
                        {"SubnetId": "subnet-0222priv1a", "VpcId": vpc_id, "CidrBlock": "10.20.10.0/24", "AvailabilityZone": f"{reg}a", "OwnerId": acct, "State": "available", "MapPublicIpOnLaunch": False, "Tags": [{"Key": "Name", "Value": "alpha-app-az1"}]},
                        {"SubnetId": "subnet-0222priv1b", "VpcId": vpc_id, "CidrBlock": "10.20.20.0/24", "AvailabilityZone": f"{reg}b", "OwnerId": acct, "State": "available", "MapPublicIpOnLaunch": False, "Tags": [{"Key": "Name", "Value": "alpha-db-az2"}]},
                    ]
                },
                "describe-route-tables": {
                    "RouteTables": [
                        {
                            "RouteTableId": "rtb-0222pub",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0222a", "RouteTableId": "rtb-0222pub", "SubnetId": "subnet-0222pub1a", "Main": False}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.20.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "vpce-0222gwlbe0001", "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "alpha-public-inspected"}],
                        },
                        {
                            "RouteTableId": "rtb-0222priv",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "Associations": [
                                {"RouteTableAssociationId": "rtbassoc-0222b", "RouteTableId": "rtb-0222priv", "SubnetId": "subnet-0222priv1a", "Main": False},
                                {"RouteTableAssociationId": "rtbassoc-0222c", "RouteTableId": "rtb-0222priv", "SubnetId": "subnet-0222priv1b", "Main": True},
                            ],
                            "Routes": [
                                {"DestinationCidrBlock": "10.20.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "10.30.0.0/16", "VpcPeeringConnectionId": "pcx-0222to0333", "State": "active"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "TransitGatewayId": tgw_id, "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "alpha-private-rtb"}],
                        },
                    ]
                },
                "describe-internet-gateways": {
                    "InternetGateways": [
                        {"InternetGatewayId": "igw-0222alpha0001", "OwnerId": acct, "Attachments": [{"VpcId": vpc_id, "State": "available"}], "Tags": [{"Key": "Name", "Value": "alpha-igw"}]}
                    ]
                },
                "describe-nat-gateways": {"NatGateways": []},
                "describe-vpc-peering-connections": {
                    "VpcPeeringConnections": [
                        {
                            "VpcPeeringConnectionId": "pcx-0222to0333",
                            "Status": {"Code": "active", "Message": "Active"},
                            "RequesterVpcInfo": {"VpcId": vpc_id, "OwnerId": acct, "CidrBlock": "10.20.0.0/16", "Region": reg},
                            "AccepterVpcInfo": {"VpcId": "vpc-0333beta00000001", "OwnerId": "333333333333", "CidrBlock": "10.30.0.0/16", "Region": reg},
                            "Tags": [{"Key": "Name", "Value": "alpha-to-beta-peer"}],
                        }
                    ]
                },
                "describe-vpc-endpoints": {
                    "VpcEndpoints": [
                        {
                            "VpcEndpointId": "vpce-0222gwlbe0001",
                            "VpcEndpointType": "GatewayLoadBalancer",
                            "VpcId": vpc_id,
                            "ServiceName": svc_name,
                            "State": "available",
                            "SubnetIds": ["subnet-0222pub1a"],
                            "OwnerId": acct,
                            "Tags": [{"Key": "Name", "Value": "alpha-to-hub-gwlb-vpce"}],
                        },
                        {
                            "VpcEndpointId": "vpce-0222s3gw0002",
                            "VpcEndpointType": "Gateway",
                            "VpcId": vpc_id,
                            "ServiceName": f"com.amazonaws.{reg}.s3",
                            "State": "available",
                            "RouteTableIds": ["rtb-0222priv"],
                            "OwnerId": acct,
                            "Tags": [{"Key": "Name", "Value": "alpha-s3-endpoint"}],
                        },
                        {
                            "VpcEndpointId": "vpce-0222ssm0003",
                            "VpcEndpointType": "Interface",
                            "VpcId": vpc_id,
                            "ServiceName": f"com.amazonaws.{reg}.ssm",
                            "State": "available",
                            "SubnetIds": ["subnet-0222priv1a"],
                            "OwnerId": acct,
                            "Tags": [{"Key": "Name", "Value": "alpha-ssm-endpoint"}],
                        },
                    ]
                },
                "describe-transit-gateways": {"TransitGateways": []},
                "describe-transit-gateway-attachments": {
                    "TransitGatewayAttachments": [
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0222alpha0001",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": "111111111111",
                            "ResourceOwnerId": acct,
                            "ResourceType": "vpc",
                            "ResourceId": vpc_id,
                            "State": "available",
                            "Tags": [{"Key": "Name", "Value": "att-customer-alpha"}],
                        }
                    ]
                },
            }
        }
    }
    return base_bundle(
        acct,
        "customer-alpha-gov",
        "aws-us-gov",
        [reg],
        {"iam": {"list-account-aliases": {"AccountAliases": ["customer-alpha-gov"]}}},
        regional,
    )


def make_beta():
    reg = "us-gov-west-1"
    acct = "333333333333"
    vpc_id = "vpc-0333beta00000001"
    tgw_id = "tgw-0111hub0000000001"

    regional = {
        reg: {
            "ec2": {
                "describe-vpcs": {
                    "Vpcs": [
                        {"VpcId": vpc_id, "CidrBlock": "10.30.0.0/16", "State": "available", "OwnerId": acct, "IsDefault": False, "Tags": [{"Key": "Name", "Value": "beta-workloads-vpc"}]}
                    ]
                },
                "describe-subnets": {
                    "Subnets": [
                        {"SubnetId": "subnet-0333pub1a", "VpcId": vpc_id, "CidrBlock": "10.30.1.0/24", "AvailabilityZone": f"{reg}a", "OwnerId": acct, "State": "available", "MapPublicIpOnLaunch": True, "Tags": [{"Key": "Name", "Value": "beta-public-az1"}]},
                        {"SubnetId": "subnet-0333priv1a", "VpcId": vpc_id, "CidrBlock": "10.30.10.0/24", "AvailabilityZone": f"{reg}a", "OwnerId": acct, "State": "available", "MapPublicIpOnLaunch": False, "Tags": [{"Key": "Name", "Value": "beta-private-az1"}]},
                    ]
                },
                "describe-route-tables": {
                    "RouteTables": [
                        {
                            "RouteTableId": "rtb-0333pub",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0333a", "RouteTableId": "rtb-0333pub", "SubnetId": "subnet-0333pub1a", "Main": False}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.30.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0333beta00001", "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "beta-public-rtb"}],
                        },
                        {
                            "RouteTableId": "rtb-0333priv",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0333b", "RouteTableId": "rtb-0333priv", "SubnetId": "subnet-0333priv1a", "Main": True}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.30.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "10.20.0.0/16", "VpcPeeringConnectionId": "pcx-0222to0333", "State": "active"},
                                {"DestinationCidrBlock": "10.0.0.0/8", "TransitGatewayId": tgw_id, "State": "active"},
                                {"DestinationCidrBlock": "172.16.0.0/12", "TransitGatewayId": tgw_id, "State": "active"},
                                {"DestinationCidrBlock": "10.90.0.0/16", "NetworkInterfaceId": "eni-0333pavm1a-trust", "InstanceId": "i-0333pavm1a000001", "State": "active"},
                                {"DestinationCidrBlock": "10.99.0.0/16", "GatewayId": "vpce-0333dead0001", "State": "blackhole"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-0333beta00001", "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "beta-private-rtb"}],
                        },
                    ]
                },
                "describe-internet-gateways": {
                    "InternetGateways": [
                        {"InternetGatewayId": "igw-0333beta00001", "OwnerId": acct, "Attachments": [{"VpcId": vpc_id, "State": "available"}], "Tags": [{"Key": "Name", "Value": "beta-igw"}]}
                    ]
                },
                "describe-nat-gateways": {
                    "NatGateways": [
                        {"NatGatewayId": "nat-0333beta00001", "VpcId": vpc_id, "SubnetId": "subnet-0333pub1a", "State": "available", "ConnectivityType": "public", "NatGatewayAddresses": [{"PublicIp": "198.51.100.30", "PrivateIp": "10.30.1.10"}], "Tags": [{"Key": "Name", "Value": "beta-nat-az1"}]}
                    ]
                },
                "describe-vpc-peering-connections": {
                    "VpcPeeringConnections": [
                        {
                            "VpcPeeringConnectionId": "pcx-0222to0333",
                            "Status": {"Code": "active", "Message": "Active"},
                            "RequesterVpcInfo": {"VpcId": "vpc-0222alpha0000001", "OwnerId": "222222222222", "CidrBlock": "10.20.0.0/16", "Region": reg},
                            "AccepterVpcInfo": {"VpcId": vpc_id, "OwnerId": acct, "CidrBlock": "10.30.0.0/16", "Region": reg},
                            "Tags": [{"Key": "Name", "Value": "alpha-to-beta-peer"}],
                        }
                    ]
                },
                "describe-vpc-endpoints": {"VpcEndpoints": []},
                "describe-instances": {
                    "Instances": [
                        {
                            "InstanceId": "i-0333pavm1a000001",
                            "ImageId": "ami-0333pavm11000001",
                            "InstanceType": "m5.xlarge",
                            "VpcId": vpc_id,
                            "SubnetId": "subnet-0333priv1a",
                            "SourceDestCheck": False,
                            "ProductCodes": [{"ProductCodeId": "6njl1pau431dv1qxipg63mvah", "ProductCodeType": "marketplace"}],
                            "State": "running",
                            "PrivateIpAddress": "10.30.10.20",
                            "Placement": {"AvailabilityZone": f"{reg}a"},
                            "NetworkInterfaces": [
                                {"NetworkInterfaceId": "eni-0333pavm1a-untrust", "SubnetId": "subnet-0333pub1a", "SourceDestCheck": False, "PrivateIpAddress": "10.30.1.20"},
                                {"NetworkInterfaceId": "eni-0333pavm1a-trust", "SubnetId": "subnet-0333priv1a", "SourceDestCheck": False, "PrivateIpAddress": "10.30.10.20"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "beta-pavm-ha-az1"}],
                        },
                        {
                            "InstanceId": "i-0333pavm1b000002",
                            "ImageId": "ami-0333pavm11000001",
                            "InstanceType": "m5.xlarge",
                            "VpcId": vpc_id,
                            "SubnetId": "subnet-0333priv1a",
                            "SourceDestCheck": False,
                            "ProductCodes": [{"ProductCodeId": "6njl1pau431dv1qxipg63mvah", "ProductCodeType": "marketplace"}],
                            "State": "running",
                            "PrivateIpAddress": "10.30.10.21",
                            "Placement": {"AvailabilityZone": f"{reg}b"},
                            "NetworkInterfaces": [
                                {"NetworkInterfaceId": "eni-0333pavm1b-untrust", "SubnetId": "subnet-0333pub1a", "SourceDestCheck": False, "PrivateIpAddress": "10.30.1.21"},
                                {"NetworkInterfaceId": "eni-0333pavm1b-trust", "SubnetId": "subnet-0333priv1a", "SourceDestCheck": False, "PrivateIpAddress": "10.30.10.21"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "beta-pavm-ha-az2"}],
                        },
                        {
                            "InstanceId": "i-0333web000000003",
                            "ImageId": "ami-0333al2023000001",
                            "InstanceType": "t3.medium",
                            "VpcId": vpc_id,
                            "SubnetId": "subnet-0333pub1a",
                            "SourceDestCheck": True,
                            "ProductCodes": [],
                            "State": "running",
                            "PrivateIpAddress": "10.30.1.50",
                            "Placement": {"AvailabilityZone": f"{reg}a"},
                            "NetworkInterfaces": [
                                {"NetworkInterfaceId": "eni-0333web0000001", "SubnetId": "subnet-0333pub1a", "SourceDestCheck": True, "PrivateIpAddress": "10.30.1.50"}
                            ],
                            "Tags": [{"Key": "Name", "Value": "firewall-training-web"}],
                        },
                    ]
                },
                "describe-images": {
                    "Images": [
                        {
                            "ImageId": "ami-0333pavm11000001",
                            "Name": "PA-VM-AWS-11.1.4-h1",
                            "Description": "Palo Alto Networks VM-Series Next-Generation Firewall",
                            "ProductCodes": [{"ProductCodeId": "6njl1pau431dv1qxipg63mvah", "ProductCodeType": "marketplace"}],
                            "ImageOwnerAlias": "aws-marketplace",
                        },
                        {
                            "ImageId": "ami-0333al2023000001",
                            "Name": "al2023-ami-2023.6.2026-x86_64",
                            "Description": "Amazon Linux 2023 AMI",
                            "ProductCodes": [],
                            "ImageOwnerAlias": "amazon",
                        },
                    ]
                },
                "describe-security-groups": {
                    "SecurityGroups": [
                        {
                            "GroupId": "sg-0333web00000001",
                            "GroupName": "beta-web-sg",
                            "Description": "Public HTTPS web tier",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "IpPermissions": [
                                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Public HTTPS"}]}
                            ],
                            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                        },
                        {
                            "GroupId": "sg-0333app00000002",
                            "GroupName": "beta-app-sg",
                            "Description": "App tier accepting traffic from web SG",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "IpPermissions": [
                                {"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443, "UserIdGroupPairs": [{"GroupId": "sg-0333web00000001", "UserId": acct, "Description": "From web tier"}]}
                            ],
                            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.30.0.0/16"}]}],
                        },
                        {
                            "GroupId": "sg-0333unused00003",
                            "GroupName": "beta-legacy-unused-sg",
                            "Description": "Unused legacy group with open ports",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "IpPermissions": [
                                {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Legacy open"}]}
                            ],
                            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                        },
                    ]
                },
                "describe-network-interfaces": {
                    "NetworkInterfaces": [
                        {"NetworkInterfaceId": "eni-0333web0000001", "SubnetId": "subnet-0333pub1a", "VpcId": vpc_id, "AvailabilityZone": f"{reg}a", "PrivateIpAddress": "10.30.1.50", "Status": "in-use", "Groups": [{"GroupId": "sg-0333web00000001", "GroupName": "beta-web-sg"}]},
                        {"NetworkInterfaceId": "eni-0333pavm1a-trust", "SubnetId": "subnet-0333priv1a", "VpcId": vpc_id, "AvailabilityZone": f"{reg}a", "PrivateIpAddress": "10.30.10.20", "Status": "in-use", "Groups": [{"GroupId": "sg-0333app00000002", "GroupName": "beta-app-sg"}]},
                    ]
                },
                "describe-network-acls": {
                    "NetworkAcls": [
                        {
                            "NetworkAclId": "acl-0333beta000001",
                            "VpcId": vpc_id,
                            "IsDefault": True,
                            "Associations": [
                                {"NetworkAclAssociationId": "aclassoc-0333a", "NetworkAclId": "acl-0333beta000001", "SubnetId": "subnet-0333pub1a"},
                                {"NetworkAclAssociationId": "aclassoc-0333b", "NetworkAclId": "acl-0333beta000001", "SubnetId": "subnet-0333priv1a"},
                            ],
                            "Entries": [
                                {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": False, "CidrBlock": "0.0.0.0/0"},
                                {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": True, "CidrBlock": "0.0.0.0/0"},
                            ],
                        }
                    ]
                },
                "describe-transit-gateway-attachments": {
                    "TransitGatewayAttachments": [
                        {
                            "TransitGatewayAttachmentId": "tgw-attach-0333beta0001",
                            "TransitGatewayId": tgw_id,
                            "TransitGatewayOwnerId": "111111111111",
                            "ResourceOwnerId": acct,
                            "ResourceType": "vpc",
                            "ResourceId": vpc_id,
                            "State": "available",
                            "Tags": [{"Key": "Name", "Value": "att-customer-beta"}],
                        }
                    ]
                },
            }
        }
    }
    return base_bundle(
        acct,
        "customer-beta-gov",
        "aws-us-gov",
        [reg],
        {"iam": {"list-account-aliases": {"AccountAliases": ["customer-beta-gov"]}}},
        regional,
    )


def make_gamma_commercial():
    reg = "us-east-1"
    acct = "444444444444"
    vpc_id = "vpc-0444gamma0000001"

    regional = {
        reg: {
            "ec2": {
                "describe-vpcs": {
                    "Vpcs": [
                        {"VpcId": vpc_id, "CidrBlock": "10.40.0.0/16", "State": "available", "OwnerId": acct, "IsDefault": False, "Tags": [{"Key": "Name", "Value": "gamma-commercial-vpc"}]}
                    ]
                },
                "describe-subnets": {
                    "Subnets": [
                        {"SubnetId": "subnet-0444pub1a", "VpcId": vpc_id, "CidrBlock": "10.40.1.0/24", "AvailabilityZone": f"{reg}a", "OwnerId": acct, "State": "available", "MapPublicIpOnLaunch": True, "Tags": [{"Key": "Name", "Value": "gamma-pub-az1"}]},
                        {"SubnetId": "subnet-0444priv1a", "VpcId": vpc_id, "CidrBlock": "10.40.10.0/24", "AvailabilityZone": f"{reg}a", "OwnerId": acct, "State": "available", "MapPublicIpOnLaunch": False, "Tags": [{"Key": "Name", "Value": "gamma-priv-az1"}]},
                    ]
                },
                "describe-route-tables": {
                    "RouteTables": [
                        {
                            "RouteTableId": "rtb-0444pub",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0444a", "RouteTableId": "rtb-0444pub", "SubnetId": "subnet-0444pub1a", "Main": False}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.40.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0444gamma0001", "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "gamma-pub-rtb"}],
                        },
                        {
                            "RouteTableId": "rtb-0444priv",
                            "VpcId": vpc_id,
                            "OwnerId": acct,
                            "Associations": [{"RouteTableAssociationId": "rtbassoc-0444b", "RouteTableId": "rtb-0444priv", "SubnetId": "subnet-0444priv1a", "Main": True}],
                            "Routes": [
                                {"DestinationCidrBlock": "10.40.0.0/16", "GatewayId": "local", "State": "active"},
                                {"DestinationCidrBlock": "10.50.0.0/16", "VpcPeeringConnectionId": "pcx-0444to0555", "State": "active"},
                                {"DestinationCidrBlock": "172.20.0.0/16", "GatewayId": "vgw-0444gamma0001", "State": "active"},
                            ],
                            "Tags": [{"Key": "Name", "Value": "gamma-priv-rtb"}],
                        },
                    ]
                },
                "describe-internet-gateways": {
                    "InternetGateways": [
                        {"InternetGatewayId": "igw-0444gamma0001", "OwnerId": acct, "Attachments": [{"VpcId": vpc_id, "State": "available"}], "Tags": [{"Key": "Name", "Value": "gamma-igw"}]}
                    ]
                },
                "describe-vpc-peering-connections": {
                    "VpcPeeringConnections": [
                        {
                            "VpcPeeringConnectionId": "pcx-0444to0555",
                            "Status": {"Code": "active", "Message": "Active"},
                            "RequesterVpcInfo": {"VpcId": vpc_id, "OwnerId": acct, "CidrBlock": "10.40.0.0/16", "Region": reg},
                            "AccepterVpcInfo": {"VpcId": "vpc-0555ext000000001", "OwnerId": "555555555555", "CidrBlock": "10.50.0.0/16", "Region": reg},
                            "Tags": [{"Key": "Name", "Value": "gamma-to-partner-peer"}],
                        }
                    ]
                },
                "describe-vpn-gateways": {
                    "VpnGateways": [
                        {"VpnGatewayId": "vgw-0444gamma0001", "State": "available", "Type": "ipsec.1", "VpcAttachments": [{"VpcId": vpc_id, "State": "attached"}], "Tags": [{"Key": "Name", "Value": "gamma-vgw"}]}
                    ]
                },
                "describe-customer-gateways": {
                    "CustomerGateways": [
                        {"CustomerGatewayId": "cgw-0444branch001", "State": "available", "Type": "ipsec.1", "IpAddress": "198.51.100.44", "BgpAsn": "65044", "Tags": [{"Key": "Name", "Value": "gamma-branch-router"}]}
                    ]
                },
                "describe-vpn-connections": {
                    "VpnConnections": [
                        {"VpnConnectionId": "vpn-0444branch001", "State": "available", "Type": "ipsec.1", "CustomerGatewayId": "cgw-0444branch001", "VpnGatewayId": "vgw-0444gamma0001", "Tags": [{"Key": "Name", "Value": "gamma-branch-vpn"}]}
                    ]
                },
            }
        }
    }
    return base_bundle(
        acct,
        "customer-gamma-commercial",
        "aws",
        [reg],
        {"iam": {"list-account-aliases": {"AccountAliases": ["customer-gamma-commercial"]}}},
        regional,
    )


def main():
    bundles = {
        "111111111111-network-hub.json": make_hub(),
        "222222222222-customer-alpha.json": make_alpha(),
        "333333333333-customer-beta.json": make_beta(),
        "444444444444-customer-gamma.json": make_gamma_commercial(),
    }
    for fname, data in bundles.items():
        p = OUT_DIR / fname
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {p}")


if __name__ == "__main__":
    main()
