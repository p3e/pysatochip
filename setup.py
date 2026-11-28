import setuptools
import importlib.util
import shutil, os

with open("docs/PYTHON_SDK.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open('requirements.txt') as f:
    requirements = f.read().splitlines()

# Copy satochip_cli into the module itself for packaging
shutil.copyfile("satochip_cli.py", "pysatochip/satochip_cli.py")

# load version.py; needlessly complicated alternative to "imp.load_source":
version_spec = importlib.util.spec_from_file_location('version', 'pysatochip/version.py')
version_module = version = importlib.util.module_from_spec(version_spec)
version_spec.loader.exec_module(version_module)

setuptools.setup(
    name="pysatochip", 
    version= version.PYSATOCHIP_VERSION,
    author="Toporin",
    maintainer="P3E",
    author_email="satochip.wallet@gmail.com",
    description="Simple python library to communicate with a Satochip hardware wallet",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/p3e/vault-firmware",
    project_urls={
        'Source': 'https://github.com/p3e/vault-firmware',
        'Tracker': 'https://github.com/p3e/vault-firmware/issues',
        'Credits': 'https://github.com/p3e/vault-firmware/blob/master/CREDITS.md',
        'Upstream SDK': 'https://github.com/Toporin/pysatochip',
        'Upstream firmware': 'https://github.com/Toporin/SatochipApplet',
    },
    install_requires=requirements,
    extras_require={
        "CLI": ["mnemonic", "click", "websockets", "nostr", "cbor2"],
        # Alternative side-channel-hardened EC backend, for environments
        # without pyca/cryptography (e.g. seedsigner-os on armv6). embit
        # bundles a prebuilt libsecp256k1; pysatochip only uses its ctypes
        # binding. Optional: cryptography is the default backend.
        "embedded": ["embit>=0.8.0"],
    },
    packages=setuptools.find_packages(),
    package_dir={
        'pysatochip': 'pysatochip'
    },
    package_data={
        'pysatochip': ['cert/*.cert'],
    },
    entry_points={"console_scripts": ["satochip-cli=pysatochip.satochip_cli:main"]},
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)",
        "Operating System :: OS Independent",
    ],
    python_requires='>=3.9',
)