import html
import re
from typing import Dict

_ROW = re.compile(r'as=AS(\d+)[^>]*>\s*AS\d+\s*</a>\s*(.+?)\s*$', re.MULTILINE)
_CC_SUFFIX = re.compile(r",\s*[A-Z]{2}$")


def parse_autnums(page: str) -> Dict[int, str]:
    names = {}
    for asn, name in _ROW.findall(page):
        names[int(asn)] = _CC_SUFFIX.sub("", html.unescape(name)).strip()
    return names
