"""
    File that will be importanted that will be imported and used as a constant list that contains the headers that will be graded against
"""

HEADERS_SAFE = ['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'cache-control']

REFERRER_POLICY = {'PASS' : ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']}