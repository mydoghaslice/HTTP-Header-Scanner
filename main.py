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
from headers import HEADERS_SAFE

# Get information from HTTP headers
def http_response(url):
    response = requests.get(url, None)

    date = datetime.now()

    if response.status_code >= 200 and response.status_code < 300:

        filename = date.strftime("%d-%m-%Y_%H-%M-%S.txt")
    
        with open(filename, "w", encoding="utf-8") as file:
            # print(response.headers)
            file.write(str(response.headers))

            headers = dict(response.headers)

    return headers

def compare_headers(headers):

    score = 0

    for header in HEADERS_SAFE:
        for key in headers.keys():
            if key == header:
                score += 1

    return ((score/10) * 100)

headers = http_response("https://httpbin.org/")
print(str(compare_headers(headers)), "% rate of success of header policy")
