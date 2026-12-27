"""Backward-compatible entry point and facade for the modular `onevpn_core` pipeline."""

import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import timezone
import gzip
import hashlib
from io import BytesIO, StringIO
import ipaddress
import json
import math
import os
import queue
import re
import shutil
import socket
import ssl
import subprocess
import tarfile
import tempfile
import threading
import time
import types
from urllib.parse import quote, urlparse
import zipfile

from cryptography import x509
import requests

from onevpn_core import (
    bundle as _bundle,
    config as _config,
    e2e as _e2e,
    geoip as _geoip,
    history as _history,
    net as _net,
    ovpn as _ovpn,
    pipeline as _pipeline,
    probing as _probing,
    providers as _providers,
)

_SUBMODULES = (
    _config,
    _net,
    _ovpn,
    _providers,
    _probing,
    _geoip,
    _e2e,
    _history,
    _bundle,
    _pipeline,
)


def _rebind_function(fn):
    bound = types.FunctionType(
        fn.__code__,
        globals(),
        fn.__name__,
        fn.__defaults__,
        fn.__closure__,
    )
    bound.__kwdefaults__ = fn.__kwdefaults__
    bound.__annotations__ = fn.__annotations__
    bound.__doc__ = fn.__doc__
    bound.__qualname__ = fn.__qualname__
    bound.__module__ = __name__
    return bound


for _mod in _SUBMODULES:
    for _name, _obj in vars(_mod).items():
        if _name.startswith("__"):
            continue
        if isinstance(_obj, types.FunctionType) and _obj.__module__.startswith("onevpn_core."):
            globals()[_name] = _rebind_function(_obj)
        elif not isinstance(_obj, types.ModuleType):
            globals()[_name] = _obj


if __name__ == "__main__":
    raise SystemExit(main())
