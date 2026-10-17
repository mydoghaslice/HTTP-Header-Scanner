"""
Description: This program requests a webpage from a specified site, then it grades the HTTP headers from least severe
    to most severe. This program is aimed to be able to quickly identify vulnerable sites which helps in the pentesting
    process.

@author: Ajay R. (mydoghaslice)
@version: August 2026

"""

import argparse
import rich
from dataclasses import dataclass
import requests
from datetime import datetime

# Get information from HTTP headers

response = requests.get('http://192.168.1.6:8080', None)

date = datetime.now()

if response.status_code >= 200 and response.status_code < 300:

    filename = date.strftime("%d-%m-%Y_%H-%M-%S.html")
    
    with open(filename, "w", encoding="utf-8") as file:
        file.write(response.text)