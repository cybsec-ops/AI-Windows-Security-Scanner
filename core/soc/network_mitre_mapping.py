NETWORK_ATTACK_MAPPING = {

445:"T1021 SMB lateral movement",
3389:"T1021 RDP brute force",
22:"T1021 SSH movement",
53:"T1071 DNS tunneling",
4444:"T1105 C2 channel",
8080:"T1071 web C2",
135:"T1047 RPC execution"

}


def map_network_technique(port):

    return NETWORK_ATTACK_MAPPING.get(port,"T1046 network scanning")