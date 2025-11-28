#!/usr/bin/env python3
"""Setup script for httpsproxy package."""

from setuptools import setup, find_packages
from pathlib import Path

# Read the contents of README file
this_directory = Path(__file__).parent
long_description = (this_directory / "README.md").read_text(encoding='utf-8')

setup(
    name="httpsproxy",
    version="1.0.0",
    description="HTTPS MITM proxy with full request/response logging",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="Your Name",
    author_email="your.email@example.com",
    url="https://github.com/yourusername/httpsproxy",
    py_modules=["https_proxy"],
    python_requires=">=3.7",
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Internet :: WWW/HTTP :: HTTP Servers",
        "Topic :: System :: Networking",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    entry_points={
        "console_scripts": [
            "httpsproxy=https_proxy:main",
        ],
    },
    keywords="https proxy mitm logging debugging ssl tls",
    project_urls={
        "Bug Reports": "https://github.com/yourusername/httpsproxy/issues",
        "Source": "https://github.com/yourusername/httpsproxy",
    },
)

