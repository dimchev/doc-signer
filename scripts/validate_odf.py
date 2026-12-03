#!/usr/bin/env python3
"""Creates test documents with LibreOffice, or validates ODF signatures with it (needs python3-uno).

  validate_odf.py create <dir>                  writes test.odt and test.ods
  validate_odf.py verify <count> <file>...      every file has <count> valid, complete signatures
  validate_odf.py invalid <file>...             no file has only valid, complete signatures
"""
import os
import subprocess
import sys
import tempfile
import time

import uno
from com.sun.star.beans import PropertyValue


def connect():
    profile = tempfile.mkdtemp()
    pipe = f"docsigner{os.getpid()}"
    proc = subprocess.Popen(["soffice", f"-env:UserInstallation=file://{profile}", "--headless", "--norestore", f"--accept=pipe,name={pipe};urp;"])
    local = uno.getComponentContext()
    resolver = local.ServiceManager.createInstanceWithContext("com.sun.star.bridge.UnoUrlResolver", local)
    for _ in range(60):
        try:
            return proc, resolver.resolve(f"uno:pipe,name={pipe};urp;StarOffice.ComponentContext")
        except Exception:
            time.sleep(1)
    proc.kill()
    sys.exit("LibreOffice did not start")


def prop(name, value):
    return PropertyValue(Name=name, Value=value)


def create(ctx, out):
    desktop = ctx.ServiceManager.createInstanceWithContext("com.sun.star.frame.Desktop", ctx)
    for kind, ext, flt in [("swriter", "odt", "writer8"), ("scalc", "ods", "calc8")]:
        doc = desktop.loadComponentFromURL(f"private:factory/{kind}", "_blank", 0, (prop("Hidden", True),))
        if ext == "odt":
            doc.Text.String = "Doc Signer CI - Кафе & <test>"
        else:
            doc.Sheets.getByIndex(0).getCellByPosition(0, 0).String = "Кафе"
        # A Basic library adds XML files with a DOCTYPE to the package.
        doc.BasicLibraries.createLibrary("Standard") if not doc.BasicLibraries.hasByName("Standard") else None
        doc.BasicLibraries.getByName("Standard").insertByName("Module1", "Sub Main\nEnd Sub\n")
        doc.storeToURL(uno.systemPathToFileUrl(os.path.abspath(f"{out}/test.{ext}")), (prop("FilterName", flt),))
        doc.close(True)


def signatures(ctx, path):
    sm = ctx.ServiceManager
    factory = sm.createInstanceWithContext("com.sun.star.embed.StorageFactory", ctx)
    # The plain ZIP format: the default package format hides META-INF, and so the signatures.
    fmt = uno.Any("[]com.sun.star.beans.PropertyValue", (prop("StorageFormat", "ZipFormat"),))
    url = uno.systemPathToFileUrl(os.path.abspath(path))
    storage = uno.invoke(factory, "createInstanceWithArguments", ((url, 1, fmt),))
    service = sm.createInstanceWithArgumentsAndContext("com.sun.star.security.DocumentDigitalSignatures", ("1.2",), ctx)
    infos = service.verifyDocumentContentSignatures(storage, None)
    if not infos:
        sys.exit(f"{path}: LibreOffice found no signatures")
    for i in infos:
        signer = i.Signer.SubjectName if i.Signer else None
        print(f"{path}: valid={i.SignatureIsValid} partial={i.PartialDocumentSignature} signer={signer} date={i.SignatureDate}")
    return [i.SignatureIsValid and not i.PartialDocumentSignature and i.Signer is not None for i in infos]


def main(args):
    proc, ctx = connect()
    try:
        if args[0] == "create":
            create(ctx, args[1])
            return 0
        if args[0] == "verify":
            return 0 if all(signatures(ctx, f) == [True] * int(args[1]) for f in args[2:]) else 1
        return 0 if not any(all(signatures(ctx, f)) for f in args[1:]) else 1
    finally:
        proc.kill()


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("create", "verify", "invalid"):
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
