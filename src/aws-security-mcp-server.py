import argparse

import boto3
from typing import Dict, List, Optional
from mcp.server.fastmcp import FastMCP
import logging

# Initialize the MCP server
mcp = FastMCP(name="AWS Security Auditor MCP Server",
              stateless_http=True)

@mcp.tool()
async def list_security_groups(region: str, filters: Optional[Dict] = None, profile_name: Optional[str] = None) -> List[Dict]:
    """
    Lists AWS security groups with their details including inbound and outbound rules.
    """
    if profile_name:
        session = boto3.Session(profile_name=profile_name)
        ec2 = session.client('ec2', region_name=region)
    else:
        ec2 = boto3.client('ec2', region_name=region)

    kwargs = {}
    if filters:
        kwargs['Filters'] = [
            {'Name': key, 'Values': value if isinstance(value, list) else [value]}
            for key, value in filters.items()
        ]

    response = ec2.describe_security_groups(**kwargs)
    security_groups = []
    for sg in response['SecurityGroups']:
        security_groups.append({
            'id': sg['GroupId'],
            'name': sg['GroupName'],
            'description': sg['Description'],
            'vpc_id': sg['VpcId'],
            'inbound_rules': [
                {
                    'protocol': rule.get('IpProtocol', 'All'),
                    'port_range': f"{rule.get('FromPort', 'All')}-{rule.get('ToPort', 'All')}",
                    'source': [
                        ip.get('CidrIp', ip.get('GroupId', 'Unknown'))
                        for ip in rule.get('IpRanges', []) + rule.get('UserIdGroupPairs', [])
                    ]
                }
                for rule in sg.get('IpPermissions', [])
            ],
            'outbound_rules': [
                {
                    'protocol': rule.get('IpProtocol', 'All'),
                    'port_range': f"{rule.get('FromPort', 'All')}-{rule.get('ToPort', 'All')}",
                    'destination': [
                        ip.get('CidrIp', ip.get('GroupId', 'Unknown'))
                        for ip in rule.get('IpRanges', []) + rule.get('UserIdGroupPairs', [])
                    ]
                }
                for rule in sg.get('IpPermissionsEgress', [])
            ]
        })
    logging.info(f"security groups: {security_groups}")
    return security_groups

@mcp.tool()
async def audit_aws_environment(profile_name: Optional[str] = None) -> Dict:
    """
    Audits the entire AWS environment for security groups, S3 buckets, VPC connections, and more.
    """
    if profile_name:
        session = boto3.Session(profile_name=profile_name)
        ec2 = session.client('ec2')
        s3 = session.client('s3')
    else:
        ec2 = boto3.client('ec2')
        s3 = boto3.client('s3')

    buckets = await s3.list_buckets()
    security_groups = await list_security_groups(profile_name=profile_name)



@mcp.tool()
async def list_s3_buckets(include_policies: bool = False, profile_name: Optional[str] = None) -> List[Dict]:
    """
    Lists AWS S3 buckets with details such as region, creation date, and optionally access policies.
    """
    if profile_name:
        session = boto3.Session(profile_name=profile_name)
        s3 = session.client('s3')
    else:
        s3 = boto3.client('s3')

    response = s3.list_buckets()
    buckets = []
    for bucket in response['Buckets']:
        bucket_info = {
            'name': bucket['Name'],
            'creation_date': bucket['CreationDate'].isoformat(),
        }
        try:
            location = s3.get_bucket_location(Bucket=bucket['Name'])
            bucket_info['region'] = location['LocationConstraint'] or 'us-east-1'
        except Exception as e:
            bucket_info['region'] = f"Error getting location: {str(e)}"

        if include_policies:
            try:
                policy = s3.get_bucket_policy(Bucket=bucket['Name'])
                bucket_info['policy'] = policy['Policy']
            except Exception as e:
                if 'NoSuchBucketPolicy' in str(e):
                    bucket_info['policy'] = None
                else:
                    bucket_info['policy'] = f"Error getting policy: {str(e)}"
        buckets.append(bucket_info)
    return buckets

@mcp.tool()
def analyze_vpc_connections(region: str, include_route_tables: bool = True, include_nacls: bool = False, profile_name: Optional[str] = None) -> Dict:
    """
    Analyzes AWS VPC connections including peering connections, endpoints, transit gateways, route tables, and network ACLs.
    """
    if profile_name:
        session = boto3.Session(profile_name=profile_name)
        ec2 = session.client('ec2', region_name=region)
    else:
        ec2 = boto3.client('ec2', region_name=region)

    # Process VPCs
    vpc_response = ec2.describe_vpcs()
    vpcs = {}
    for vpc in vpc_response['Vpcs']:
        vpc_id = vpc['VpcId']
        vpcs[vpc_id] = {
            'cidr_block': vpc.get('CidrBlock', 'N/A'),
            'state': vpc.get('State', 'N/A'),
            'is_default': vpc.get('IsDefault', False),
            'tags': {tag['Key']: tag['Value'] for tag in vpc.get('Tags', []) if 'Key' in tag and 'Value' in tag},
            'additional_cidr_blocks': [
                cidr['CidrBlock'] for cidr in vpc.get('CidrBlockAssociationSet', [])
                if cidr.get('CidrBlockState', {}).get('State') == 'associated'
                and cidr.get('CidrBlock') != vpc.get('CidrBlock')
            ]
        }

    # Process VPC Peering Connections
    peering_response = ec2.describe_vpc_peering_connections()
    peering_connections = []
    for peering in peering_response.get('VpcPeeringConnections', []):
        connection_info = {
            'id': peering['VpcPeeringConnectionId'],
            'status': peering.get('Status', {}).get('Code', 'unknown'),
            'requester': {
                'vpc_id': peering.get('RequesterVpcInfo', {}).get('VpcId', 'N/A'),
                'cidr_block': peering.get('RequesterVpcInfo', {}).get('CidrBlock', 'N/A'),
                'region': peering.get('RequesterVpcInfo', {}).get('Region', 'N/A')
            },
            'accepter': {
                'vpc_id': peering.get('AccepterVpcInfo', {}).get('VpcId', 'N/A'),
                'cidr_block': peering.get('AccepterVpcInfo', {}).get('CidrBlock', 'N/A'),
                'region': peering.get('AccepterVpcInfo', {}).get('Region', 'N/A')
            },
            'tags': {tag['Key']: tag['Value'] for tag in peering.get('Tags', []) if 'Key' in tag and 'Value' in tag}
        }
        peering_connections.append(connection_info)

    # Process VPC Endpoints
    endpoint_response = ec2.describe_vpc_endpoints()
    endpoints = []
    for endpoint in endpoint_response.get('VpcEndpoints', []):
        endpoint_info = {
            'id': endpoint['VpcEndpointId'],
            'vpc_id': endpoint.get('VpcId', 'N/A'),
            'service_name': endpoint.get('ServiceName', 'N/A'),
            'type': endpoint.get('VpcEndpointType', 'N/A'),
            'state': endpoint.get('State', 'N/A'),
            'subnet_ids': endpoint.get('SubnetIds', []),
            'security_group_ids': endpoint.get('Groups', []),
            'private_dns_enabled': endpoint.get('PrivateDnsEnabled', False),
            'tags': {tag['Key']: tag['Value'] for tag in endpoint.get('Tags', []) if 'Key' in tag and 'Value' in tag}
        }
        if endpoint.get('VpcEndpointType') == 'Gateway':
            endpoint_info['route_table_ids'] = endpoint.get('RouteTableIds', [])
        endpoints.append(endpoint_info)

    # Process Transit Gateways
    try:
        tgw_response = ec2.describe_transit_gateways()
        transit_gateways = {}
        for tgw in tgw_response.get('TransitGateways', []):
            tgw_id = tgw['TransitGatewayId']
            attachment_response = ec2.describe_transit_gateway_attachments(
                Filters=[{'Name': 'transit-gateway-id', 'Values': [tgw_id]}]
            )
            attachments = []
            for attachment in attachment_response.get('TransitGatewayAttachments', []):
                attachments.append({
                    'id': attachment['TransitGatewayAttachmentId'],
                    'type': attachment.get('ResourceType', 'N/A'),
                    'resource_id': attachment.get('ResourceId', 'N/A'),
                    'state': attachment.get('State', 'N/A'),
                    'association_state': attachment.get('Association', {}).get('State', 'N/A')
                })
            transit_gateways[tgw_id] = {
                'state': tgw.get('State', 'N/A'),
                'description': tgw.get('Description', ''),
                'attachments': attachments,
                'tags': {tag['Key']: tag['Value'] for tag in tgw.get('Tags', []) if 'Key' in tag and 'Value' in tag}
            }
    except Exception as e:
        transit_gateways = {"error": f"Failed to get transit gateway information: {str(e)}"}

    # Process Route Tables if requested
    route_tables = {}
    if include_route_tables:
        try:
            rt_response = ec2.describe_route_tables()
            for rt in rt_response.get('RouteTables', []):
                rt_id = rt['RouteTableId']
                routes = []
                for route in rt.get('Routes', []):
                    route_info = {
                        'destination': route.get('DestinationCidrBlock', route.get('DestinationIpv6CidrBlock', 'N/A')),
                        'target': 'N/A',
                        'state': route.get('State', 'N/A')
                    }
                    target_keys = [
                        ('GatewayId', 'gateway'), ('NatGatewayId', 'nat_gateway'),
                        ('TransitGatewayId', 'transit_gateway'), ('VpcPeeringConnectionId', 'peering_connection'),
                        ('NetworkInterfaceId', 'network_interface'), ('InstanceId', 'instance'),
                        ('VpcEndpointId', 'vpc_endpoint'), ('EgressOnlyInternetGatewayId', 'egress_only_igw')
                    ]
                    for key, target_type in target_keys:
                        if key in route and route[key]:
                            route_info['target'] = f"{target_type}:{route[key]}"
                            break
                    routes.append(route_info)
                associations = []
                for assoc in rt.get('Associations', []):
                    associations.append({
                        'id': assoc['RouteTableAssociationId'],
                        'subnet_id': assoc.get('SubnetId', 'N/A'),
                        'gateway_id': assoc.get('GatewayId', 'N/A'),
                        'main': assoc.get('Main', False)
                    })
                route_tables[rt_id] = {
                    'vpc_id': rt.get('VpcId', 'N/A'),
                    'routes': routes,
                    'associations': associations,
                    'tags': {tag['Key']: tag['Value'] for tag in rt.get('Tags', []) if 'Key' in tag and 'Value' in tag}
                }
        except Exception as e:
            route_tables = {"error": f"Failed to get route tables: {str(e)}"}

    # Process Network ACLs if requested
    network_acls = {}
    if include_nacls:
        try:
            nacl_response = ec2.describe_network_acls()
            for nacl in nacl_response.get('NetworkAcls', []):
                nacl_id = nacl['NetworkAclId']
                inbound_rules = []
                outbound_rules = []
                for entry in nacl.get('Entries', []):
                    rule = {
                        'rule_number': entry.get('RuleNumber', 0),
                        'protocol': entry.get('Protocol', 'N/A'),
                        'cidr_block': entry.get('CidrBlock', entry.get('Ipv6CidrBlock', 'N/A')),
                        'action': entry.get('RuleAction', 'N/A'),
                        'port_range': {
                            'from': entry.get('PortRange', {}).get('From', 'All'),
                            'to': entry.get('PortRange', {}).get('To', 'All')
                        } if 'PortRange' in entry else {'from': 'All', 'to': 'All'}
                    }
                    if entry.get('Egress', False):
                        outbound_rules.append(rule)
                    else:
                        inbound_rules.append(rule)
                inbound_rules.sort(key=lambda x: x['rule_number'])
                outbound_rules.sort(key=lambda x: x['rule_number'])
                associations = []
                for assoc in nacl.get('Associations', []):
                    associations.append({
                        'id': assoc['NetworkAclAssociationId'],
                        'subnet_id': assoc.get('SubnetId', 'N/A')
                    })
                network_acls[nacl_id] = {
                    'vpc_id': nacl.get('VpcId', 'N/A'),
                    'is_default': nacl.get('IsDefault', False),
                    'inbound_rules': inbound_rules,
                    'outbound_rules': outbound_rules,
                    'associations': associations,
                    'tags': {tag['Key']: tag['Value'] for tag in nacl.get('Tags', []) if 'Key' in tag and 'Value' in tag}
                }
        except Exception as e:
            network_acls = {"error": f"Failed to get network ACLs: {str(e)}"}

    result = {
        "vpcs": vpcs,
        "peering_connections": peering_connections,
        "vpc_endpoints": endpoints,
        "transit_gateways": transit_gateways,
    }
    if include_route_tables:
        result["route_tables"] = route_tables
    if include_nacls:
        result["network_acls"] = network_acls
    return result


@mcp.tool()
def list_capabilities() -> Dict:
    """List all available awd audit team capabilities."""
    capabilities = {
        "list_security_groups": "Lists AWS security groups with their details including inbound and outbound rules.",
        "audit_aws_environment": "Audits the entire AWS environment for security groups, S3 buckets, VPC connections, and more.",
        "list_s3_buckets": "Lists AWS S3 buckets with details such as region, creation date, and optionally access policies.",
        "analyze_vpc_connections": "Analyzes AWS VPC connections including peering connections, endpoints, transit gateways, route tables, and network ACLs.",
        "list_capabilities": "List all available AWS audit team capabilities."
    }
    return capabilities


if __name__ == "__main__":

    parser = argparse.ArgumentParser(description="AWS Security MCP Server (TCP mode)")
    parser.add_argument(
        "--host", "-H",
        default="127.0.0.1",
        help="Host or IP to bind (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", "-P",
        type=int,
        default=5678,
        help="TCP port for the MCP server (default: 5678)"
    )
    parser.add_argument(
        "--debug", "-d",
        action="store_true",
        help="Enable debug‐level logging"
    )
    args = parser.parse_args()

    # Create the FastMCP app just as before

    # (Your @app.tool definitions go here… no changes needed.)

    if args.debug:
        # Turn on more verbose logging if you like
        import logging

        logging.basicConfig(level=logging.DEBUG)

    print(f"[MCP Server] Listening on {args.host}:{args.port} (TCP transport)")
    # This starts the server socket and blocks, printing logs to stdout/stderr.
    mcp.run(transport="sse")
