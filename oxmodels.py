"""The device models (Oxidized calls them models; LibreNMS calls them OS) that Oxidized can back up: the files in
Oxidized's lib/oxidized/model, plus any custom models in Oxidized's own model folder. Used for the model dropdowns and
to warn about a model Oxidized doesn't have, which makes Oxidized skip the device."""

import glob
import os

import core

# Oxidized 1.0 (github.com/ytti/oxidized, lib/oxidized/model). A model added to Oxidized later shows as unknown here
# until this list is updated; it still works, the panel only warns.
BUILTIN = (
    "acmepacket", "acos", "acsw", "addpack", "adtran", "adva", "aen", "aireos", "airfiber", "airos", "alteonos",
    "alvarion", "aos", "aos7", "aoscx", "aosw", "apc_aos", "apcaos", "arbos", "aricentiss", "arubainstant", "asa",
    "asternos", "asyncos", "audiocodes", "audiocodesmp", "awplus", "axos", "bdcom", "boss", "br6910", "c4cmts",
    "cambium", "cambiumepmp", "casa", "catos", "ciscoce", "cisconga", "ciscosma", "ciscosmb", "ciscovpn3k", "cnos",
    "comnetms", "comtrol", "comware", "coriant8600", "coriantgroove", "corianttmos", "cumulus", "datacom", "dcnos",
    "defacto", "dellx", "dlink", "dlinknextgen", "dnos", "dslcommands", "dslsetup", "eatonnetwork", "eciapollo",
    "edgecos", "edgeos", "edgeswitch", "efos", "eltex", "enterasys", "enterasys800", "enterprise_sonic", "eos",
    "exalink", "f5os", "fabricos", "fastiron", "fiberdriver", "firebrick", "firelinuxos", "firewareos",
    "fortigate", "fortios", "fortiwlc", "fsos", "ftd", "ftos", "fujitsupy", "gaiaos", "garderos", "gcombnps",
    "grandstream", "grandstreamht8xx", "h3c", "hatteras", "hios", "hirschmann", "hpebladesystem", "hpemsa",
    "hpmsm", "ibos", "icotera", "ingate", "ios", "iosxe", "iosxr", "ipos", "ironware", "isam", "itmgos", "ivanti",
    "junos", "kornfeldos", "lancom", "lenovonos", "linksyssrw", "linuxgeneric", "macros", "masteros", "mimosab11",
    "ml66", "mlnxos", "mtrlrfs", "ndms", "necix", "netgear", "netonix", "netscaler", "nodegrid", "nos",
    "nsxconfig", "nsxdfw", "nsxfirewall", "nxos", "ocnos", "onefinity", "oneos", "openbsd", "opengear", "openwrt",
    "opnsense", "os10", "os6", "panos", "panos_api", "perle", "pfsense", "planet", "powerconnect", "procurve",
    "purityos", "qtech", "quantaos", "raisecom", "rgos", "riverbed", "routeros", "saos", "saos10", "screenos",
    "sgos", "siklu", "siklumhtg", "sixwind", "slxos", "smartax", "smartbyte", "smartcs", "sofinet", "sonicos",
    "speedtouch", "srlinux", "sros", "srosmd", "stoneos", "swos", "tdre", "telco", "tmos", "tnsr", "tplink",
    "trango", "truenas", "ucs", "unifiap", "uplinkolt", "viptela", "voltaire", "voss", "vrp", "vsololt", "vyatta",
    "vyos", "weos", "xos", "yamaha", "zhoneolt", "zteolt", "zy1308", "zynos", "zynosadsl", "zynoscli", "zynosgs",
    "zynosmgs",
)


def custom():
    """Models in Oxidized's own model folder (<config>/model/*.rb), which Oxidized loads before its built-in ones."""
    out = set()
    for p in glob.glob(os.path.join(core.OX_DIR, "model", "*.rb")):
        try:
            with open(p) as f:
                if f.read(len(core.PATCH_MARK)) == core.PATCH_MARK:
                    continue                    # the panel's small fix to a built-in model, not a model of its own
        except OSError:
            pass
        out.add(os.path.basename(p)[:-3].lower())
    return sorted(out)


def known():
    return sorted(set(BUILTIN) | set(custom()))


def is_known(model):
    return bool(model) and str(model).lower() in known()
