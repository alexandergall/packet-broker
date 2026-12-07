import setuptools
import sys

setuptools.setup(
    name="packet-broker-rtap",
    version="0.0.1",
    scripts = [ "rtap" ],
    install_requires = [
        "jsonschema"
    ]
)
