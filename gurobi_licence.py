# Gurobi licence loader.
#
# This is OPTIONAL : it only loads Web Licence Service (WLS) credentials.
# If no WLS credentials are found, it returns None and the model falls back to the default
# Gurobi environment, which automatically reads a standard licence file (academic named-user,
# gurobi.lic, GRB_LICENSE_FILE, ...). So a standard academic licence works out of the box,
# without touching this file.
#
# To use WLS instead, provide credentials via EITHER:
#   1) environment variables  GRB_WLSACCESSID / GRB_WLSSECRET / GRB_LICENSEID, or
#   2) a gitignored  gurobi_wls_local.json  at the repository root
#      (copy gurobi_wls_local.json.example and fill in your WLS licence).
import json
import os
import pathlib


def _load():
    aid, sec, lid = (os.environ.get("GRB_WLSACCESSID"),
                     os.environ.get("GRB_WLSSECRET"),
                     os.environ.get("GRB_LICENSEID"))
    if aid and sec and lid:
        return {"WLSACCESSID": aid, "WLSSECRET": sec, "LICENSEID": int(lid)}
    here = pathlib.Path(__file__).resolve()
    for base in (here.parent, *here.parents):
        p = base / "gurobi_wls_local.json"
        if p.exists():
            d = json.load(open(p))
            d["LICENSEID"] = int(d["LICENSEID"])
            return d
    # No WLS credentials : None signals the model to use the default (standard-licence) environment.
    return None


gurobi_licence = _load()
