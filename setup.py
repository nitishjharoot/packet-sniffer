from setuptools import setup, find_packages

setup(
    name="packet-sniffer",
    version="1.0.0",
    description="Packet sniffer with protocol breakdown, filtering, and traffic statistics",
    packages=find_packages(),
    install_requires=["scapy>=2.5.0"],
    entry_points={"console_scripts": ["sniffer=sniffer.cli:main"]},
    python_requires=">=3.10",
)
