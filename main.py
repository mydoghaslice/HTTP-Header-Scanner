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
from headers import HEADERS_SAFE, REFERRER_POLICY

# Get information from HTTP headers
def http_response(url):
    response = requests.get(url, None)

    date = datetime.now()

    if response.status_code >= 200 and response.status_code < 300:

        filename = date.strftime("%d-%m-%Y_%H-%M-%S.txt")

        headers = {}
    
        with open(filename, "w", encoding="utf-8") as file:
            # print(response.headers)
            file.write(str(response.headers))

            for key, value in response.headers.items():
                headers[key.lower()] = value

    return headers

def compare_headers(headers):

    score = 0

    present_headers = {}

    for header in HEADERS_SAFE:
        if header in headers:
            present_headers[header] = headers[header]
            score += 1

    return (((score/10) * 100), present_headers)

def check_values(present_headers):

    score = 0

    def check_x_content_type_options():
        if present_headers["x-content-type-options"].lower() == "nosniff":
            return True
        else:
            return False

    def check_strict_content_security():
        print("strict-content-security func reached")

    def check_content_security_policy():
        values = present_headers["content-security-policy"].split(";")

    def check_strict_transport_security():
        values = present_headers["strict-transport-security"].split(";")

        for flag in values:
            if flag.split("=")[0].lower().strip() == "max-age":
                if int(flag.split("=")[1]) >= 31536000:
                    return True
                else:
                    return False

    def check_x_frame_options():
        value = present_headers["x-frame-options"].strip().lower()

        if value == 'deny' or value == 'sameorigin':
            return True

    def check_refferer_policy():
        value = present_headers["referrer-policy"].strip().lower()

        if value in REFERRER_POLICY["PASS"]:
            print("Referrer policy safe")
            return True

    def check_permissions_policy():
        print("permissions-policy func reached")

    def check_cross_origin_opener_policy():
        print("cross-origin-opener-policy func reached")

    def check_cross_origin_resource_policy():
        print("cross-origin-resource-policy func reached")

    def check_cache_control():
        print("cache-control func reached")

    commands = {
       "x-content-type-options" : check_x_content_type_options,
       "content-security-policy": check_content_security_policy,
       "strict-transport-security": check_strict_transport_security,
       "x-frame-options": check_x_frame_options,
       "referrer-policy": check_refferer_policy,
       "permissions-policy": check_permissions_policy,
       "cross-origin-opener-policy": check_cross_origin_opener_policy,
       "cross-origin-resource-policy": check_cross_origin_resource_policy,
       "cache-control": check_cache_control
    }

    for header in present_headers:
        command_call = commands[header]
        if command_call():
            score += 1

    return (score/len(present_headers.keys()) * 100)

# Saves a dictionary that contains the headers from the response
headers = http_response("http://127.0.0.1:8000/good")

# Saves the percentage of security headers that are present and the list of headers present to check qualitative values
percentage, present_headers = compare_headers(headers)
print("File containing website headers saved to local directory")
print(str(percentage), "% rate of success of header policy")
print("Present security headers include:\n", present_headers.keys())

# Compares qualitative header values e.g: what is the max-age value for strict-transport-security
print(check_values(present_headers), "% of headers have a good value")
