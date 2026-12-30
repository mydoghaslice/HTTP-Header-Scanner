"""
Description: This program requests a webpage from a specified site, then it grades the HTTP headers from least severe
    to most severe. This program is aimed to be able to quickly identify vulnerable sites which helps in the pentesting
    process.

@author: Ajay R. (mydoghaslice)
@version: August 2026

"""

import argparse
import requests
from datetime import datetime
from headers import HEADERS_SAFE, RP, PP, COOP, CORP, CC, CSP

# Argparse

def arguments():

    parser = argparse.ArgumentParser(prog="HTTP(S) Header Scanner", description="This tool is to read the header output of a website request to determine if the website is safe or not. IMPORTANT: For example if a site has content-security-policy and has a specific site linked under the directive script-src the grader will mark that security header as failed.", epilog="Example: ")

    parser.add_argument("url", help="URL of target website", type=str)
    parser.add_argument("-o", "--output", help="Outputs to a specific file, simple names ONLY", type=str, )
    parser.add_argument("-t", "--time", help="How many seconds to timeout after in seconds", type=int, default=5)
    parser.add_argument("-v", "--verbose", help="Verbose output in the terminal", action="store_true")

    return parser.parse_args()

# Get information from HTTP headers

def http_response(url, output, time):
    try:
        response = requests.get(url.strip(), timeout=time)
    except requests.exceptions.MissingSchema or requests.exceptions.InvalidURL:
        raise SystemExit("Badly formed URL, try again. Could also be port being accessed if using local address")

    date = datetime.now()

    if response.status_code >= 200 and response.status_code < 300:
        if output is not None:
            filename = output
        else:
            filename = date.strftime("%d-%m-%Y_%H-%M-%S.txt")

        headers = {}
        
        with open(filename, "w", encoding="utf-8") as file:
            # print(response.headers)
            file.write(str(response.headers))
            
            for key, value in response.headers.items():
                headers[key.lower()] = value

    return headers

# Checks which headers actually match the approved list. Approved list located in: headers.py

def compare_headers(headers):

    score = 0

    present_headers = {}

    for header in HEADERS_SAFE:
        if header in headers:
            present_headers[header] = headers[header]
            score += 1

    return (((score/len(HEADERS_SAFE)) * 100), present_headers)

# Master function that has a bunch of sub-functions

def check_values(present_headers):

    score = 0

    def check_x_content_type_options():
        if present_headers["x-content-type-options"].lower() == "nosniff":
            return True
        else:
            return False

    def check_content_security_policy():
        values = present_headers["content-security-policy"].split(";")

        directives = {}

        for directive in values:
            directives[directive.strip().split(" ")[0]] = directive.split()[1:]

        for directive, values in directives.items():
            for value in values:
                if value not in CSP[directive]:
                    return False

        return True
            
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

        if value in RP["PASS"]:
            return True

    def check_permissions_policy():

        features = []
        values = []

        segments = present_headers["permissions-policy"].split(",")

        for value in segments:
            features.append(value.split("=")[0].strip())
            values.append(value.split("=")[1].strip())

        feature_score = 0

        for feature in PP["FEATURES"]:
            if feature in features:
                feature_score += 1

        if (feature_score/len(PP["FEATURES"]) * 100) < 50:
            return False

        for value in values:
            if value != "()" and value != "(self)":
                return False

        return True

    def check_cross_origin_opener_policy():
        if present_headers["cross-origin-opener-policy"].lower() in COOP:
            return True
        else:
            return False

    def check_cross_origin_resource_policy():
        if present_headers["cross-origin-resource-policy"].lower() in CORP:
            return True
        else:
            return False

    def check_cache_control():
        if present_headers["cache-control"].lower() in CC:
            return True
        else:
            return False


    # Automates command calling and passes necessary information to each function
    commands = {
       "x-content-type-options" : check_x_content_type_options,
       "content-security-policy": check_content_security_policy,
       "strict-transport-security": check_strict_transport_security,
       "x-frame-options": check_x_frame_options,
       "referrer-policy": check_refferer_policy,
       "permissions-policy": check_permissions_policy,
       "cross-origin-opener-policy": check_cross_origin_opener_policy,
       "cross-origin-resource-policy": check_cross_origin_resource_policy,
       "cache-control": check_cache_control,
       "content-security-policy": check_content_security_policy
    }

    for header in present_headers:
        command_call = commands[header]
        if command_call():
            score += 1

    try:
        return (score/len(present_headers.keys()) * 100)
    except ZeroDivisionError:
        raise SystemExit("Website returned with 0 meaningful headers most probably none other than 'server' and 'date'")


def main():

    args = arguments()

    # Saves a dictionary that contains the headers from the response
    headers = http_response(args.url, args.output, args.time)

    # Saves the percentage of security headers that are present and the list of headers present to check qualitative values
    percentage, present_headers = compare_headers(headers)
    print("File containing website headers saved to local directory")
    print(str(percentage), "% rate of success of header policy")

    if args.verbose:
        print("Present security headers include:")
        for header in present_headers.keys():
            print(header)

    # Compares qualitative header values e.g: what is the max-age value for strict-transport-security
    print(check_values(present_headers), "% of headers have a good value")

if __name__ == "__main__":
    main()


