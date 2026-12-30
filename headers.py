"""
    File that will be importanted that will be imported and used as a constant list that contains the headers that will be graded against
"""

HEADERS_SAFE = ['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'cache-control']

RP= {'PASS' : ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']}

PP = {'FEATURES': ['geolocation', 'microphone', 'usb', 'payment', 'camera']}

COOP = ['same-origin', 'same-origin-allow-popups', 'noopener-allow-popups']

CORP = ['same-origin', 'same-site']

CC = ['no-store', 'private', 'no-cache']

CSP = {'D-KEY':{'default-src', 'script-src', 'base-uri', 'frame-ancestors', 'form-action'}, 'default-src':["'self'","'none'"], 'script-src':["'strict-dynamic'", "'self'", "'none'"], 'base-uri':["'none'","'self'"], 'frame-ancestors':["'none'","'self'"], 'form-action':["'none'","'self'"]}
