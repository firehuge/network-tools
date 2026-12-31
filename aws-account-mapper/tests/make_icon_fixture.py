"""Build the synthetic icon-pack zip used by test_icon_pack.py.

The files are simple generated shapes with AWS-style file names. No AWS icon artwork is included.
The repository ignores *.zip, so the zip is generated here instead of being committed.
"""
import zipfile
from pathlib import Path

OUT = Path(__file__).resolve().parent / "fixtures" / "synthetic-aws-icons.zip"

FILES = {
    'Asset-Package_TEST/Architecture-Service-Icons_TEST/Arch_Test/64/Arch_Amazon-Virtual-Private-Cloud_64.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_Amazon-VPC_Virtual-private-cloud-VPC_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Architecture-Service-Icons_TEST/Arch_Test/64/Arch_AWS-Transit-Gateway_64.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_AWS-Transit-Gateway_Transit-Gateway-Attachment_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_Amazon-VPC_Internet-Gateway_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_Amazon-VPC_NAT-Gateway_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Architecture-Service-Icons_TEST/Arch_Test/64/Arch_Amazon-EC2_64.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#ED7100"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_Elastic-Load-Balancing_Application-Load-Balancer_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_Elastic-Load-Balancing_Network-Load-Balancer_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_Elastic-Load-Balancing_Gateway-Load-Balancer_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Architecture-Service-Icons_TEST/Arch_Test/64/Arch_AWS-PrivateLink_64.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Architecture-Service-Icons_TEST/Arch_Test/64/Arch_AWS-Direct-Connect_64.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Architecture-Service-Icons_TEST/Arch_Test/64/Arch_AWS-Site-to-Site-VPN_64.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_Amazon-VPC_Customer-Gateway_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Architecture-Service-Icons_TEST/Arch_Test/64/Arch_Amazon-Route-53_64.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#8C4FFF"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Architecture-Service-Icons_TEST/Arch_Test/64/Arch_AWS-Network-Firewall_64.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#DD344C"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/Resource-Icons_TEST/Res_Test/Res_48/Res_General-Icons_Corporate-data-center_48.svg': b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#7D8998"/><text x="32" y="38" font-size="14" text-anchor="middle" fill="#fff">T</text></svg>',
    'Asset-Package_TEST/README.txt': b'synthetic test package, not AWS artwork',
}


def build(path=OUT):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in FILES.items():
            zf.writestr(name, data)
    return path


if __name__ == "__main__":
    print(build())
