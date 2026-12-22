//! Diameter (RFC 6733, 4004, 4072, 7155, 8506) with the 3GPP attributes of TS 29.061, 29.212, 29.214, 29.229, 29.272, 29.329 and 32.299.
use super::{appkit::*, attrs::{self, K}, dhcp::enterprise};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx};

fields! {
    DIA = proto("diameter", "Diameter Protocol", "DIAMETER");
    VER = hex("diameter.version", "Version", 2);
    LEN = uint("diameter.length", "Length");
    FL = hex("diameter.flags", "Flags", 2);
    F_R = boolean("diameter.flags.request", "Request");
    F_P = boolean("diameter.flags.proxyable", "Proxyable");
    F_E = boolean("diameter.flags.error", "Error");
    F_T = boolean("diameter.flags.T", "T(Potentially re-transmitted message)");
    F_4 = boolean("diameter.flags.reserved4", "Reserved");
    F_5 = boolean("diameter.flags.reserved5", "Reserved");
    F_6 = boolean("diameter.flags.reserved6", "Reserved");
    F_7 = boolean("diameter.flags.reserved7", "Reserved");
    CMD = uint("diameter.cmd.code", "Command Code");
    APP = uint("diameter.applicationId", "ApplicationId").vals_fn(app);
    HBH = hex("diameter.hopbyhopid", "Hop-by-Hop Identifier", 8);
    E2E = hex("diameter.endtoendid", "End-to-End Identifier", 8);
    ANS_IN = framenum("diameter.answer_in", "Answer In");
    ANS_TO = framenum("diameter.answer_to", "Request In");
    RTIME = duration("diameter.resp_time", "Response Time");
    AVP = bytes("diameter.avp", "AVP");
    AC = uint("diameter.avp.code", "AVP Code");
    AF = hex("diameter.avp.flags", "AVP Flags", 2);
    A_V = boolean("diameter.flags.vendorspecific", "Vendor-Specific");
    A_M = boolean("diameter.flags.mandatory", "Mandatory");
    A_P = boolean("diameter.avp.flags.protected", "Protected");
    A_3 = boolean("diameter.avp.flags.reserved3", "Reserved");
    A_4 = boolean("diameter.avp.flags.reserved4", "Reserved");
    A_5 = boolean("diameter.avp.flags.reserved5", "Reserved");
    A_6 = boolean("diameter.avp.flags.reserved6", "Reserved");
    A_7 = boolean("diameter.avp.flags.reserved7", "Reserved");
    AL = uint("diameter.avp.len", "AVP Length");
    AVEN = uint("diameter.avp.vendorId", "AVP Vendor Id").vals_fn(enterprise);
    VENID = uint("diameter.vendorId", "VendorId").vals_fn(enterprise);
    UNK = bytes("diameter.avp.unknown", "Value");
    BAD = bytes("diameter.avp.invalid-data", "Data");
    PAD = bytes("diameter.avp.pad", "Padding");
    IP_F = uint("diameter.Host-IP-Address.addr_family", "Host-IP-Address Address Family").vals(FAMILY);
    IP_4 = ipv4("diameter.Host-IP-Address.IPv4", "Host-IP-Address Address");
    IP_6 = ipv6("diameter.Host-IP-Address.IPv6", "Host-IP-Address Address");
    IP_E = string("diameter.Host-IP-Address.E164", "Host-IP-Address Address");
    IP_B = bytes("diameter.Host-IP-Address.Bytes", "Host-IP-Address Address");
    P_R = hex("diameter.framed_ipv6_prefix_reserved", "Framed IPv6 Prefix Reserved byte", 2);
    P_L = uint("diameter.framed_ipv6_prefix_length", "Framed IPv6 Prefix length (in bits)");
    P_B = bytes("diameter.framed_ipv6_prefix_bytes", "Framed IPv6 Prefix as a bytestring");
    P_A = ipv6("diameter.framed_ipv6_prefix_ipv6", "Framed IPv6 Prefix as an IPv6 address");
    IMEISV = string("diameter.user_equipment_info.imeisv", "IMEISV");
    UEMAC = mac("diameter.user_equipment_info.mac", "MAC");
}
const FAMILY: &[(u64, &str)] = &[(1, "IPv4"), (2, "IPv6"), (3, "NSAP"), (6, "IEEE-802"), (8, "E-164")];
const RES: &[(u64, &str)] = &[(1001, "DIAMETER_MULTI_ROUND_AUTH"), (2001, "DIAMETER_SUCCESS"), (2002, "DIAMETER_LIMITED_SUCCESS"), (3001, "DIAMETER_COMMAND_UNSUPPORTED"), (3002, "DIAMETER_UNABLE_TO_DELIVER"), (3003, "DIAMETER_REALM_NOT_SERVED"), (3004, "DIAMETER_TOO_BUSY"), (3005, "DIAMETER_LOOP_DETECTED"), (3006, "DIAMETER_REDIRECT_INDICATION"), (3007, "DIAMETER_APPLICATION_UNSUPPORTED"), (3008, "DIAMETER_INVALID_HDR_BITS"), (3009, "DIAMETER_INVALID_AVP_BITS"), (3010, "DIAMETER_UNKNOWN_PEER"),
    (4001, "DIAMETER_AUTHENTICATION_REJECTED"), (4002, "DIAMETER_OUT_OF_SPACE"), (4003, "DIAMETER_ELECTION_LOST"), (4010, "DIAMETER_END_USER_SERVICE_DENIED"), (4011, "DIAMETER_CREDIT_CONTROL_NOT_APPLICABLE"), (4012, "DIAMETER_CREDIT_LIMIT_REACHED"), (4013, "DIAMETER_USER_NAME_REQUIRED"), (5001, "DIAMETER_AVP_UNSUPPORTED"), (5002, "DIAMETER_UNKNOWN_SESSION_ID"), (5003, "DIAMETER_AUTHORIZATION_REJECTED"), (5004, "DIAMETER_INVALID_AVP_VALUE"), (5005, "DIAMETER_MISSING_AVP"), (5006, "DIAMETER_RESOURCES_EXCEEDED"), (5007, "DIAMETER_CONTRADICTING_AVPS"), (5008, "DIAMETER_AVP_NOT_ALLOWED"), (5009, "DIAMETER_AVP_OCCURS_TOO_MANY_TIMES"), (5010, "DIAMETER_NO_COMMON_APPLICATION"), (5011, "DIAMETER_UNSUPPORTED_VERSION"), (5012, "DIAMETER_UNABLE_TO_COMPLY"), (5013, "DIAMETER_INVALID_BIT_IN_HEADER"), (5014, "DIAMETER_INVALID_AVP_LENGTH"), (5015, "DIAMETER_INVALID_MESSAGE_LENGTH"), (5016, "DIAMETER_INVALID_AVP_BIT_COMBO"), (5017, "DIAMETER_NO_COMMON_SECURITY"), (5030, "DIAMETER_USER_UNKNOWN"), (5031, "DIAMETER_RATING_FAILED")];
const XRES: &[(u64, &str)] = &[(2001, "DIAMETER_FIRST_REGISTRATION"), (2002, "DIAMETER_SUBSEQUENT_REGISTRATION"), (2003, "DIAMETER_UNREGISTERED_SERVICE"), (2004, "DIAMETER_SUCCESS_SERVER_NAME_NOT_STORED"), (4181, "DIAMETER_AUTHENTICATION_DATA_UNAVAILABLE"), (5001, "DIAMETER_ERROR_USER_UNKNOWN"), (5002, "DIAMETER_ERROR_IDENTITIES_DONT_MATCH"), (5003, "DIAMETER_ERROR_IDENTITY_NOT_REGISTERED"), (5004, "DIAMETER_ERROR_ROAMING_NOT_ALLOWED"), (5005, "DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED"), (5006, "DIAMETER_ERROR_AUTH_SCHEME_NOT_SUPPORTED"), (5420, "DIAMETER_ERROR_UNKNOWN_EPS_SUBSCRIPTION"), (5421, "DIAMETER_ERROR_RAT_NOT_ALLOWED"), (5422, "DIAMETER_ERROR_EQUIPMENT_UNKNOWN")];
crate::attrs! { "diameter.";
    0 1 Str "User-Name"; 0 4 Ip4 "NAS-IP-Address"; 0 5 U32 "NAS-Port"; 0 6 I32 "Service-Type"; 0 7 I32 "Framed-Protocol"; 0 8 Addr "Framed-IP-Address"; 0 9 Oct "Framed-IP-Netmask"; 0 11 Str "Filter-Id"; 0 12 U32 "Framed-MTU"; 0 18 Str "Reply-Message"; 0 24 Oct "State"; 0 25 Oct "Class"; 0 27 U32 "Session-Timeout"; 0 28 U32 "Idle-Timeout"; 0 30 Str "Called-Station-Id"; 0 31 Str "Calling-Station-Id"; 0 32 Str "NAS-Identifier"; 0 33 Oct "Proxy-State";
    0 41 U32 "Acct-Delay-Time"; 0 44 Oct "Accounting-Session-Id"; 0 45 I32 "Acct-Authentic"; 0 46 U32 "Acct-Session-Time"; 0 50 Str "Acct-Multi-Session-Id"; 0 55 Time "Event-Timestamp"; 0 61 I32 "NAS-Port-Type"; 0 77 Str "Connect-Info"; 0 79 Oct "EAP-Message"; 0 85 U32 "Acct-Interim-Interval"; 0 87 Str "NAS-Port-Id"; 0 88 Str "Framed-Pool"; 0 89 Oct "Chargeable-User-Identity"; 0 95 Oct "NAS-IPv6-Address"; 0 96 Oct "Framed-Interface-Id"; 0 97 Prefix6 "Framed-IPv6-Prefix"; 0 102 Oct "EAP-Key-Name"; 0 124 U64 "MIP6-Feature-Vector"; 0 125 Grp "MIP6-Home-Link-Prefix";
    0 257 Addr "Host-IP-Address"; 0 258 U32 "Auth-Application-Id"; 0 259 U32 "Acct-Application-Id"; 0 260 Grp "Vendor-Specific-Application-Id"; 0 261 I32 "Redirect-Host-Usage" = &[(0, "DONT_CACHE"), (1, "ALL_SESSION"), (2, "ALL_REALM"), (3, "REALM_AND_APPLICATION"), (4, "ALL_APPLICATION"), (5, "ALL_HOST"), (6, "ALL_USER")]; 0 262 U32 "Redirect-Max-Cache-Time"; 0 263 Str "Session-Id"; 0 264 Str "Origin-Host"; 0 265 U32 "Supported-Vendor-Id"; 0 266 U32 "Vendor-Id"; 0 267 U32 "Firmware-Revision"; 0 268 I32 "Result-Code" = RES; 0 269 Str "Product-Name"; 0 270 U32 "Session-Binding";
    0 271 I32 "Session-Server-Failover" = &[(0, "REFUSE_SERVICE"), (1, "TRY_AGAIN"), (2, "ALLOW_SERVICE"), (3, "TRY_AGAIN_ALLOW_SERVICE")]; 0 272 U32 "Multi-Round-Time-Out"; 0 273 I32 "Disconnect-Cause" = &[(0, "REBOOTING"), (1, "BUSY"), (2, "DO_NOT_WANT_TO_TALK_TO_YOU")]; 0 274 I32 "Auth-Request-Type" = &[(1, "AUTHENTICATE_ONLY"), (2, "AUTHORIZE_ONLY"), (3, "AUTHORIZE_AUTHENTICATE")]; 0 276 U32 "Auth-Grace-Period"; 0 277 I32 "Auth-Session-State" = &[(0, "STATE_MAINTAINED"), (1, "NO_STATE_MAINTAINED")]; 0 278 U32 "Origin-State-Id"; 0 279 Grp "Failed-AVP"; 0 280 Str "Proxy-Host"; 0 281 Str "Error-Message"; 0 282 Str "Route-Record"; 0 283 Str "Destination-Realm"; 0 284 Grp "Proxy-Info"; 0 285 I32 "Re-Auth-Request-Type" = &[(0, "AUTHORIZE_ONLY"), (1, "AUTHORIZE_AUTHENTICATE")]; 0 287 U64 "Accounting-Sub-Session-Id"; 0 291 U32 "Authorization-Lifetime"; 0 292 Str "Redirect-Host"; 0 293 Str "Destination-Host"; 0 294 Str "Error-Reporting-Host";
    0 295 I32 "Termination-Cause" = &[(1, "DIAMETER_LOGOUT"), (2, "DIAMETER_SERVICE_NOT_PROVIDED"), (3, "DIAMETER_BAD_ANSWER"), (4, "DIAMETER_ADMINISTRATIVE"), (5, "DIAMETER_LINK_BROKEN"), (6, "DIAMETER_AUTH_EXPIRED"), (7, "DIAMETER_USER_MOVED"), (8, "DIAMETER_SESSION_TIMEOUT")]; 0 296 Str "Origin-Realm"; 0 297 Grp "Experimental-Result"; 0 298 I32 "Experimental-Result-Code" = XRES; 0 299 I32 "Inband-Security-Id" = &[(0, "NO_INBAND_SECURITY"), (1, "TLS")]; 0 300 Str "E2E-Sequence";
    0 363 U64 "Accounting-Input-Octets"; 0 364 U64 "Accounting-Output-Octets"; 0 365 U64 "Accounting-Input-Packets"; 0 366 U64 "Accounting-Output-Packets"; 0 400 Str "NAS-Filter-Rule"; 0 401 Grp "Tunneling"; 0 402 Grp "CHAP-Auth"; 0 403 I32 "CHAP-Algorithm"; 0 404 Oct "CHAP-Ident"; 0 405 Oct "CHAP-Response"; 0 407 Str "QoS-Filter-Rule"; 0 411 Oct "CC-Correlation-Id"; 0 412 U64 "CC-Input-Octets"; 0 413 Grp "CC-Money"; 0 414 U64 "CC-Output-Octets"; 0 415 U32 "CC-Request-Number"; 0 416 I32 "CC-Request-Type" = &[(1, "INITIAL_REQUEST"), (2, "UPDATE_REQUEST"), (3, "TERMINATION_REQUEST"), (4, "EVENT_REQUEST")]; 0 417 U64 "CC-Service-Specific-Units"; 0 418 I32 "CC-Session-Failover" = &[(0, "FAILOVER_NOT_SUPPORTED"), (1, "FAILOVER_SUPPORTED")]; 0 419 U32 "CC-Sub-Session-Id"; 0 420 U32 "CC-Time"; 0 421 U64 "CC-Total-Octets"; 0 422 I32 "Check-Balance-Result"; 0 423 Grp "Cost-Information"; 0 424 Str "Cost-Unit"; 0 425 U32 "Currency-Code"; 0 426 I32 "Credit-Control" = &[(0, "CREDIT_AUTHORIZATION"), (1, "RE_AUTHORIZATION")]; 0 427 I32 "Credit-Control-Failure-Handling" = &[(0, "TERMINATE"), (1, "CONTINUE"), (2, "RETRY_AND_TERMINATE")]; 0 428 I32 "Direct-Debiting-Failure-Handling"; 0 429 I32 "Exponent"; 0 430 Grp "Final-Unit-Indication"; 0 431 Grp "Granted-Service-Unit"; 0 432 U32 "Rating-Group"; 0 433 I32 "Redirect-Address-Type"; 0 434 Grp "Redirect-Server"; 0 435 Str "Redirect-Server-Address"; 0 436 I32 "Requested-Action" = &[(0, "DIRECT_DEBITING"), (1, "REFUND_ACCOUNT"), (2, "CHECK_BALANCE"), (3, "PRICE_ENQUIRY")]; 0 437 Grp "Requested-Service-Unit"; 0 438 Str "Restriction-Filter-Rule"; 0 439 U32 "Service-Identifier"; 0 440 Grp "Service-Parameter-Info"; 0 441 U32 "Service-Parameter-Type"; 0 442 Oct "Service-Parameter-Value"; 0 443 Grp "Subscription-Id"; 0 444 Str "Subscription-Id-Data"; 0 445 Grp "Unit-Value"; 0 446 Grp "Used-Service-Unit"; 0 447 I64 "Value-Digits"; 0 448 U32 "Validity-Time"; 0 449 I32 "Final-Unit-Action" = &[(0, "TERMINATE"), (1, "REDIRECT"), (2, "RESTRICT_ACCESS")]; 0 450 I32 "Subscription-Id-Type" = &[(0, "END_USER_E164"), (1, "END_USER_IMSI"), (2, "END_USER_SIP_URI"), (3, "END_USER_NAI"), (4, "END_USER_PRIVATE")]; 0 451 Time "Tariff-Time-Change"; 0 452 I32 "Tariff-Change-Usage"; 0 453 U32 "G-S-U-Pool-Identifier"; 0 454 I32 "CC-Unit-Type"; 0 455 I32 "Multiple-Services-Indicator" = &[(0, "MULTIPLE_SERVICES_NOT_SUPPORTED"), (1, "MULTIPLE_SERVICES_SUPPORTED")]; 0 456 Grp "Multiple-Services-Credit-Control"; 0 457 Grp "G-S-U-Pool-Reference"; 0 458 Grp "User-Equipment-Info"; 0 459 I32 "User-Equipment-Info-Type" = &[(0, "IMEISV"), (1, "MAC"), (2, "EUI64"), (3, "MODIFIED_EUI64")]; 0 460 Oct "User-Equipment-Info-Value"; 0 461 Str "Service-Context-Id"; 0 462 Oct "EAP-Payload"; 0 463 Oct "EAP-Reissued-Payload"; 0 464 Oct "EAP-Master-Session-Key"; 0 465 U64 "Accounting-EAP-Auth-Method"; 0 480 I32 "Accounting-Record-Type" = &[(1, "EVENT_RECORD"), (2, "START_RECORD"), (3, "INTERIM_RECORD"), (4, "STOP_RECORD")]; 0 483 I32 "Accounting-Realtime-Required" = &[(1, "DELIVER_AND_GRANT"), (2, "GRANT_AND_STORE"), (3, "GRANT_AND_LOSE")]; 0 485 U32 "Accounting-Record-Number"; 0 486 Grp "MIP6-Agent-Info"; 0 496 F32 "Token-Rate"; 0 497 F32 "Bucket-Depth"; 0 498 F32 "Peak-Traffic-Rate"; 0 499 U32 "Minimum-Policed-Unit"; 0 500 U32 "Maximum-Packet-Size"; 0 621 Grp "OC-Supported-Features"; 0 622 U64 "OC-Feature-Vector"; 0 623 Grp "OC-OLR"; 0 624 U64 "OC-Sequence-Number"; 0 625 U32 "OC-Validity-Duration"; 0 626 I32 "OC-Report-Type"; 0 627 U32 "OC-Reduction-Percentage";
    10415 1 Str "3GPP-IMSI"; 10415 2 Oct "3GPP-Charging-Id"; 10415 3 I32 "3GPP-PDP-Type"; 10415 5 Str "3GPP-GPRS-Negotiated-QoS-Profile"; 10415 6 Oct "3GPP-SGSN-Address"; 10415 7 Oct "3GPP-GGSN-Address"; 10415 8 Str "3GPP-IMSI-MCC-MNC"; 10415 9 Str "3GPP-GGSN-MCC-MNC"; 10415 10 Oct "3GPP-NSAPI"; 10415 11 Oct "3GPP-Session-Stop-Indicator"; 10415 12 Str "3GPP-Selection-Mode"; 10415 13 Oct "3GPP-Charging-Characteristics"; 10415 15 Oct "3GPP-SGSN-IPv6-Address"; 10415 16 Oct "3GPP-GGSN-IPv6-Address"; 10415 18 Str "3GPP-SGSN-MCC-MNC"; 10415 21 Oct "3GPP-RAT-Type"; 10415 22 Oct "3GPP-User-Location-Info"; 10415 23 Oct "3GPP-MS-TimeZone"; 10415 500 I32 "Abort-Cause"; 10415 501 Oct "Access-Network-Charging-Address"; 10415 502 Grp "Access-Network-Charging-Identifier"; 10415 503 Oct "Access-Network-Charging-Identifier-Value"; 10415 504 Str "AF-Application-Identifier"; 10415 505 Oct "AF-Charging-Identifier"; 10415 507 Str "Flow-Description"; 10415 509 U32 "Flow-Number"; 10415 510 Grp "Flows"; 10415 511 I32 "Flow-Status" = &[(0, "ENABLED-UPLINK"), (1, "ENABLED-DOWNLINK"), (2, "ENABLED"), (3, "DISABLED"), (4, "REMOVED")]; 10415 512 I32 "Flow-Usage" = &[(0, "NO_INFORMATION"), (1, "RTCP"), (2, "AF_SIGNALLING")]; 10415 513 I32 "Specific-Action"; 10415 515 U32 "Max-Requested-Bandwidth-DL"; 10415 516 U32 "Max-Requested-Bandwidth-UL"; 10415 517 Grp "Media-Component-Description"; 10415 518 U32 "Media-Component-Number"; 10415 519 Grp "Media-Sub-Component"; 10415 520 I32 "Media-Type" = &[(0, "AUDIO"), (1, "VIDEO"), (2, "DATA"), (3, "APPLICATION"), (4, "CONTROL"), (5, "TEXT"), (6, "MESSAGE")]; 10415 521 U32 "RR-Bandwidth"; 10415 522 U32 "RS-Bandwidth"; 10415 523 I32 "SIP-Forking-Indication"; 10415 524 Str "Codec-Data"; 10415 525 Str "Service-URN"; 10415 526 Oct "Acceptable-Service-Info"; 10415 527 I32 "Service-Info-Status"; 10415 551 U32 "AF-Requested-Data";
    10415 600 Oct "Visited-Network-Identifier"; 10415 601 Str "Public-Identity"; 10415 602 Str "Server-Name"; 10415 603 Grp "Server-Capabilities"; 10415 604 U32 "Mandatory-Capability"; 10415 605 U32 "Optional-Capability"; 10415 606 Oct "Cx-User-Data"; 10415 607 U32 "SIP-Number-Auth-Items"; 10415 608 Str "SIP-Authentication-Scheme"; 10415 609 Oct "SIP-Authenticate"; 10415 610 Oct "SIP-Authorization"; 10415 611 Oct "SIP-Authentication-Context"; 10415 612 Grp "SIP-Auth-Data-Item"; 10415 613 U32 "SIP-Item-Number"; 10415 614 I32 "Server-Assignment-Type" = &[(0, "NO_ASSIGNMENT"), (1, "REGISTRATION"), (2, "RE_REGISTRATION"), (3, "UNREGISTERED_USER"), (4, "TIMEOUT_DEREGISTRATION"), (5, "USER_DEREGISTRATION"), (6, "TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME"), (7, "USER_DEREGISTRATION_STORE_SERVER_NAME"), (8, "ADMINISTRATIVE_DEREGISTRATION"), (9, "AUTHENTICATION_FAILURE"), (10, "AUTHENTICATION_TIMEOUT"), (11, "DEREGISTRATION_TOO_MUCH_DATA")]; 10415 615 Grp "Deregistration-Reason"; 10415 616 I32 "Reason-Code"; 10415 617 Str "Reason-Info"; 10415 618 Grp "Charging-Information"; 10415 619 Str "Primary-Event-Charging-Function-Name"; 10415 620 Str "Secondary-Event-Charging-Function-Name"; 10415 621 Str "Primary-Charging-Collection-Function-Name"; 10415 622 Str "Secondary-Charging-Collection-Function-Name"; 10415 623 I32 "User-Authorization-Type" = &[(0, "REGISTRATION"), (1, "DE_REGISTRATION"), (2, "REGISTRATION_AND_CAPABILITIES")]; 10415 624 I32 "User-Data-Already-Available" = &[(0, "USER_DATA_NOT_AVAILABLE"), (1, "USER_DATA_ALREADY_AVAILABLE")]; 10415 625 Oct "Confidentiality-Key"; 10415 626 Oct "Integrity-Key"; 10415 628 Grp "Supported-Features"; 10415 629 U32 "Feature-List-ID"; 10415 630 U32 "Feature-List"; 10415 637 U32 "UAR-Flags"; 10415 640 Oct "Path"; 10415 641 Oct "Contact"; 10415 655 U32 "SAR-Flags";
    10415 700 Grp "User-Identity"; 10415 701 Oct "MSISDN"; 10415 702 Oct "Sh-User-Data"; 10415 703 I32 "Data-Reference" = &[(0, "RepositoryData"), (10, "IMSPublicIdentity"), (11, "IMSUserState"), (12, "S-CSCFName"), (13, "InitialFilterCriteria"), (14, "LocationInformation"), (15, "UserState"), (16, "ChargingInformation"), (17, "MSISDN"), (18, "PSIActivation"), (19, "DSAI")]; 10415 704 Oct "Service-Indication"; 10415 705 I32 "Subs-Req-Type"; 10415 706 I32 "Requested-Domain"; 10415 707 I32 "Current-Location"; 10415 708 I32 "Identity-Set"; 10415 709 Time "Expiry-Time"; 10415 713 U32 "Requested-Nodes"; 10415 900 Oct "TMGI"; 10415 909 Str "RAI";
    10415 1000 I32 "Bearer-Usage"; 10415 1001 Grp "Charging-Rule-Install"; 10415 1002 Grp "Charging-Rule-Remove"; 10415 1003 Grp "Charging-Rule-Definition"; 10415 1004 Str "Charging-Rule-Base-Name"; 10415 1005 Oct "Charging-Rule-Name"; 10415 1006 I32 "Event-Trigger"; 10415 1007 I32 "Metering-Method"; 10415 1008 I32 "Offline"; 10415 1009 I32 "Online"; 10415 1010 U32 "Precedence"; 10415 1011 I32 "Reporting-Level"; 10415 1016 Grp "QoS-Information"; 10415 1018 Grp "Charging-Rule-Report"; 10415 1019 I32 "PCC-Rule-Status"; 10415 1020 Oct "Bearer-Identifier"; 10415 1021 I32 "Bearer-Operation"; 10415 1022 Grp "Access-Network-Charging-Identifier-Gx"; 10415 1023 I32 "Bearer-Control-Mode"; 10415 1024 I32 "Network-Request-Support"; 10415 1025 U32 "Guaranteed-Bitrate-DL"; 10415 1026 U32 "Guaranteed-Bitrate-UL"; 10415 1027 I32 "IP-CAN-Type" = &[(0, "3GPP-GPRS"), (1, "DOCSIS"), (2, "xDSL"), (3, "WiMAX"), (4, "3GPP2"), (5, "3GPP-EPS"), (6, "Non-3GPP-EPS"), (7, "FBA"), (8, "3GPP-5GS"), (9, "Non-3GPP-5GS")]; 10415 1028 I32 "QoS-Class-Identifier"; 10415 1031 I32 "Rule-Failure-Code"; 10415 1032 I32 "RAT-Type" = &[(0, "WLAN"), (1, "VIRTUAL"), (1000, "UTRAN"), (1001, "GERAN"), (1002, "GAN"), (1003, "HSPA_EVOLUTION"), (1004, "EUTRAN"), (1005, "EUTRAN-NB-IoT"), (1006, "NR"), (2000, "CDMA2000_1X"), (2001, "HRPD"), (2002, "UMB"), (2003, "EHRPD")]; 10415 1034 Grp "Allocation-Retention-Priority"; 10415 1040 U32 "APN-Aggregate-Max-Bitrate-DL"; 10415 1041 U32 "APN-Aggregate-Max-Bitrate-UL"; 10415 1045 I32 "Session-Release-Cause"; 10415 1046 U32 "Priority-Level"; 10415 1047 I32 "Pre-emption-Capability" = &[(0, "PRE-EMPTION_CAPABILITY_ENABLED"), (1, "PRE-EMPTION_CAPABILITY_DISABLED")]; 10415 1048 I32 "Pre-emption-Vulnerability" = &[(0, "PRE-EMPTION_VULNERABILITY_ENABLED"), (1, "PRE-EMPTION_VULNERABILITY_DISABLED")]; 10415 1049 Grp "Default-EPS-Bearer-QoS"; 10415 1050 Oct "AN-GW-Address"; 10415 1058 Grp "Flow-Information"; 10415 1080 I32 "Flow-Direction" = &[(0, "UNSPECIFIED"), (1, "DOWNLINK"), (2, "UPLINK"), (3, "BIDIRECTIONAL")];
    10415 1400 Grp "Subscription-Data"; 10415 1401 Grp "Terminal-Information"; 10415 1402 Str "IMEI"; 10415 1403 Str "Software-Version"; 10415 1404 Oct "QoS-Subscribed"; 10415 1405 U32 "ULR-Flags"; 10415 1406 U32 "ULA-Flags"; 10415 1407 Oct "Visited-PLMN-Id"; 10415 1408 Grp "Requested-EUTRAN-Authentication-Info"; 10415 1409 Grp "Requested-UTRAN-GERAN-Authentication-Info"; 10415 1410 U32 "Number-Of-Requested-Vectors"; 10415 1411 Oct "Re-Synchronization-Info"; 10415 1412 U32 "Immediate-Response-Preferred"; 10415 1413 Grp "Authentication-Info"; 10415 1414 Grp "E-UTRAN-Vector"; 10415 1415 Grp "UTRAN-Vector"; 10415 1416 Grp "GERAN-Vector"; 10415 1417 I32 "Network-Access-Mode" = &[(0, "PACKET_AND_CIRCUIT"), (1, "Reserved"), (2, "ONLY_PACKET")]; 10415 1418 I32 "HPLMN-ODB"; 10415 1419 U32 "Item-Number"; 10415 1420 I32 "Cancellation-Type" = &[(0, "MME_UPDATE_PROCEDURE"), (1, "SGSN_UPDATE_PROCEDURE"), (2, "SUBSCRIPTION_WITHDRAWAL"), (3, "UPDATE_PROCEDURE_IWF"), (4, "INITIAL_ATTACH_PROCEDURE")]; 10415 1421 U32 "DSR-Flags"; 10415 1422 U32 "DSA-Flags"; 10415 1423 U32 "Context-Identifier"; 10415 1424 I32 "Subscriber-Status" = &[(0, "SERVICE_GRANTED"), (1, "OPERATOR_DETERMINED_BARRING")]; 10415 1425 U32 "Operator-Determined-Barring"; 10415 1426 U32 "Access-Restriction-Data"; 10415 1427 Str "APN-OI-Replacement"; 10415 1428 I32 "All-APN-Configurations-Included-Indicator" = &[(0, "All_APN_CONFIGURATIONS_INCLUDED"), (1, "MODIFIED/ADDED_APN_CONFIGURATIONS_INCLUDED")]; 10415 1429 Grp "APN-Configuration-Profile"; 10415 1430 Grp "APN-Configuration"; 10415 1431 Grp "EPS-Subscribed-QoS-Profile"; 10415 1432 I32 "VPLMN-Dynamic-Address-Allowed" = &[(0, "NOTALLOWED"), (1, "ALLOWED")]; 10415 1435 Grp "AMBR"; 10415 1436 Grp "CSG-Subscription-Data"; 10415 1437 U32 "CSG-Id"; 10415 1438 I32 "PDN-GW-Allocation-Type" = &[(0, "STATIC"), (1, "DYNAMIC")]; 10415 1439 Time "Expiration-Date"; 10415 1441 U32 "IDA-Flags"; 10415 1442 U32 "PUA-Flags"; 10415 1443 U32 "NOR-Flags"; 10415 1444 Str "User-Id"; 10415 1445 I32 "Equipment-Status" = &[(0, "WHITELISTED"), (1, "BLACKLISTED"), (2, "GREYLISTED")]; 10415 1446 Oct "Regional-Subscription-Zone-Code"; 10415 1447 Oct "RAND"; 10415 1448 Oct "XRES"; 10415 1449 Oct "AUTN"; 10415 1450 Oct "KASME"; 10415 1452 Oct "Trace-Collection-Entity"; 10415 1456 I32 "PDN-Type" = &[(0, "IPv4"), (1, "IPv6"), (2, "IPv4v6"), (3, "IPv4_OR_IPv6")]; 10415 1457 I32 "Roaming-Restricted-Due-To-Unsupported-Feature"; 10415 1458 Grp "Trace-Data"; 10415 1459 Str "Trace-Reference"; 10415 1474 Oct "GMLC-Number"; 10415 1489 Oct "SGSN-Number"; 10415 1490 U32 "IDR-Flags"; 10415 1493 I32 "ICS-Indicator"; 10415 1615 I32 "UE-SRVCC-Capability" = &[(0, "UE-SRVCC-NOT-SUPPORTED"), (1, "UE-SRVCC-SUPPORTED")]; 10415 1616 I32 "MPS-Priority"; 10415 1617 I32 "VPLMN-LIPA-Allowed" = &[(0, "LIPA-NOTALLOWED"), (1, "LIPA-ALLOWED")]; 10415 1619 U32 "Subscribed-Periodic-RAU-TAU-Timer"; 10415 1635 U32 "PUR-Flags"; 10415 1638 U32 "CLR-Flags"; 10415 1645 Oct "MME-Number-for-MT-SMS"; 10415 1677 Oct "Group-PLMN-Id"; 10415 1679 U32 "AIR-Flags"; 10415 2403 Oct "MSC-Number"; 10415 3300 Oct "SC-Address"; 10415 3301 Oct "SM-RP-UI";
}
pub static ATTR_MODULE: Module = Module { fields: &ATTR_FIELDS, dissectors: &[] };
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&DIA, diameter).on(&[On(Tcp, 3868), On(Sctp, 3868), On(SctpPpid, 46), On(SctpPpid, 47), HeurTcp]).heur(ok).decoder(|| Box::new(Dec::default()))] };

fn app(v: u64) -> Option<&'static str> {
    Some(match v { 0 => "Diameter Common Messages", 1 => "NASREQ", 2 => "Mobile IPv4", 3 => "Diameter Base Accounting", 4 => "Diameter Credit Control Application", 5 => "Diameter Extensible Authentication Protocol (EAP) Application", 6 => "Diameter Session Initiation Protocol (SIP) Application", 16777216 => "3GPP Cx", 16777217 => "3GPP Sh", 16777222 => "3GPP Gq", 16777236 => "3GPP Rx", 16777238 => "3GPP Gx", 16777250 => "3GPP STa", 16777251 => "3GPP S6a/S6d", 16777252 => "3GPP S13/S13'", 16777255 => "3GPP SLg", 16777264 => "3GPP SWm", 16777265 => "3GPP SWx", 16777267 => "3GPP S9", 16777272 => "3GPP S6b", 16777291 => "3GPP SLh", 16777302 => "3GPP Sy", 16777312 => "3GPP S6c", 16777313 => "3GPP SGd", 0xffff_ffff => "Relay", _ => return None })
}
fn command(v: u32) -> Option<&'static str> {
    Some(match v {
        257 => "Capabilities-Exchange", 258 => "Re-Auth", 260 => "AA-Mobile-Node", 262 => "Home-Agent-MIP", 265 => "AA", 268 => "Diameter-EAP", 271 => "Accounting", 272 => "Credit-Control", 274 => "Abort-Session", 275 => "Session-Termination", 280 => "Device-Watchdog", 282 => "Disconnect-Peer", 283 => "User-Authorization", 284 => "Server-Assignment", 285 => "Location-Info", 286 => "Multimedia-Auth", 287 => "Registration-Termination", 288 => "Push-Profile",
        300 => "User-Authorization", 301 => "Server-Assignment", 302 => "Location-Info", 303 => "Multimedia-Auth", 304 => "Registration-Termination", 305 => "Push-Profile", 306 => "User-Data", 307 => "Profile-Update", 308 => "Subscribe-Notifications", 309 => "Push-Notification",
        316 => "3GPP-Update-Location", 317 => "3GPP-Cancel-Location", 318 => "3GPP-Authentication-Information", 319 => "3GPP-Insert-Subscriber-Data", 320 => "3GPP-Delete-Subscriber-Data", 321 => "3GPP-Purge-UE", 322 => "3GPP-Reset", 323 => "3GPP-Notify", 324 => "3GPP-ME-Identity-Check",
        8388620 => "3GPP-Provide-Location", 8388621 => "3GPP-Location-Report", 8388622 => "3GPP-LCS-Routing-Info", 8388635 => "Spending-Limit", 8388636 => "Spending-Status-Notification", 8388637 => "TDF-Session", 8388645 => "MO-Forward-Short-Message", 8388646 => "MT-Forward-Short-Message", 8388647 => "Send-Routing-Info-for-SM", 8388663 => "GCS-Notification", 8388722 => "Modify-Uecontext", 8388718 => "Configuration-Information", _ => return None,
    })
}
/// Version 1, no reserved flag bits, sane length, and a first AVP that fits.
fn ok(d: &[u8]) -> bool {
    if d.len() < 28 || d[0] != 1 || d[4] & 0x0f != 0 { return false; }
    let n = u32::from_be_bytes([0, d[1], d[2], d[3]]); let l = u32::from_be_bytes([0, d[25], d[26], d[27]]);
    n >= 20 && n % 4 == 0 && command(u32::from_be_bytes([0, d[5], d[6], d[7]])).is_some() && d[24] & 0x1f == 0 && l >= 8 && l <= n - 20
}
#[derive(Default)]
struct Dec { m: Matcher }
impl Decoder for Dec {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if d.len() < 20 { return if d.first().is_some_and(|v| *v != 1) { Frame::Reject } else { Frame::Need(20) }; }
        let n = u32::from_be_bytes([0, d[1], d[2], d[3]]) as usize;
        if d[0] != 1 || n < 20 { return Frame::Reject; }
        if d.len() < n { return Frame::Need(n); }
        let key = u32::from_be_bytes([d[12], d[13], d[14], d[15]]) as u64;
        if d[4] & 0x80 != 0 { self.m.map.remove(&key); self.m.request(key, cx); } else { self.m.response(key, cx, &ANS_TO, Some(&RTIME)); }
        Frame::Pdu(n)
    }
}
fn diameter<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let len = (b.be24(1)? as usize).min(b.len());
    cx.layer(&DIA, b, len);
    cx.be(&VER, b, 0, 1)?; cx.be(&LEN, b, 1, 3)?;
    let f = b.u8(4)?; let req = f & 0x80 != 0; let c = b.be24(5)?;
    let name = command(c).unwrap_or("Unknown");
    info!(cx, "{name} {} | ", if req { "Request" } else { "Answer" });
    let k = cx.add(&FL, b, 4, 1, Value::U(f as u64));
    for (m, s) in [(0x80, "Request"), (0x40, "Proxyable"), (0x20, "Error"), (0x10, "T(Potentially re-transmitted message)")] { if f & m != 0 { append!(cx, k, ", {s}"); } }
    cx.open(); cx.flags(b, 4, 1, &[(&F_R, 128), (&F_P, 64), (&F_E, 32), (&F_T, 16), (&F_4, 8), (&F_5, 4), (&F_6, 2), (&F_7, 1)])?; cx.close();
    let k = cx.add(&CMD, b, 5, 3, Value::U(c as u64)); label!(cx, k, "Command Code: {name} ({c})");
    cx.be(&APP, b, 8, 4)?; let h = cx.be(&HBH, b, 12, 4)?; cx.be(&E2E, b, 16, 4)?;
    if req { cx.link_response(h, &ANS_TO, &ANS_IN); }
    cx.add_meta();
    avps(cx, b.sub(20, len.saturating_sub(20)), 0)
}
fn avps<'a>(cx: &mut Cx<'a>, b: Buf<'a>, depth: u8) -> R {
    let mut o = 0; let mut equip = 0;
    while o < b.len() {
        let (code, f, l) = (b.be32(o)?, b.u8(o + 4)?, b.be24(o + 5)? as usize);
        let v = f & 0x80 != 0; let hd = if v { 12 } else { 8 };
        let ven = if v { b.be32(o + 8)? } else { 0 };
        if l < hd { cx.expert(Sev::Warn, "Malformed", "Wrong AVP length"); return Err(Short); }
        let whole = l.next_multiple_of(4).min(b.len() - o);
        let a = attrs::find(&ATTRS, ven, code); let name = a.map_or("Unknown", |a| a.f.label);
        let k = cx.add(&AVP, b, o, whole, Value::Y(b.bytes(o, whole)?)); label!(cx, k, "{name}");
        cx.open();
        let c = cx.add(&AC, b, o, 4, Value::U(code as u64)); label!(cx, c, "AVP Code: {code} {name}");
        let c = cx.add(&AF, b, o + 4, 1, Value::U(f as u64));
        for (m, s) in [(0x80, "Vendor-Specific"), (0x40, "Mandatory"), (0x20, "Protected")] { if f & m != 0 { append!(cx, c, ", {s}: Set"); } }
        cx.open(); cx.flags(b, o + 4, 1, &[(&A_V, 128), (&A_M, 64), (&A_P, 32), (&A_3, 16), (&A_4, 8), (&A_5, 4), (&A_6, 2), (&A_7, 1)])?; cx.close();
        cx.be(&AL, b, o + 5, 3)?; if v { cx.be(&AVEN, b, o + 8, 4)?; }
        b.bytes(o + hd, l - hd)?;
        let d = b.sub(o + hd, l - hd);
        match a {
            None => { if d.len() > 0 { cx.bytes(&UNK, d, 0, d.len())?; append!(cx, k, ": {}", hexstr(&d.d[..d.len().min(48)])); } }
            Some(a) => {
                match (a.kind, cx.attr_value(a.kind, d)) {
                    (K::Grp, _) => { cx.add(&a.f, d, 0, d.len(), Value::Y(d.d)); if depth < 16 { cx.open(); let r = avps(cx, d, depth + 1); cx.close(); r?; } }
                    (_, Some(x)) => {
                        // Diameter times count from 1900.
                        let x = if let Value::T(t) = x { Value::T(t - 2_208_988_800_000_000_000) } else { x };
                        let n = cx.add(&a.f, d, 0, d.len(), x);
                        // Enumerated values are signed on the wire but looked up as plain numbers.
                        let mut s = if cx.full() { match x { Value::I(i) if !matches!(a.f.vals, Vals::None) => format!("{} ({i})", a.f.lookup(i as u64).unwrap_or("Unknown")), _ => x.pretty(&a.f) } } else { String::new() };
                        if matches!(x, Value::I(_)) { label!(cx, n, "{name}: {s}"); }
                        if a.kind == K::Addr { if let Some(t) = address(cx, d, code == 257)? { s = t; } }
                        if a.kind == K::Prefix6 && d.len() >= 2 { cx.open(); cx.be(&P_R, d, 0, 1)?; cx.be(&P_L, d, 1, 1)?; let n = (d.len() - 2).min(16); cx.bytes(&P_B, d, 2, n)?; let mut x = [0; 16]; x[..n].copy_from_slice(&d.d[2..2 + n]); cx.add(&P_A, d, 2, n, Value::Ip6(x)); cx.close(); }
                        append!(cx, k, ": {s}");
                        match (ven, code) {
                            (0, 265 | 266) => { cx.be(&VENID, d, 0, 4)?; }
                            (0, 459) => equip = d.be32(0)? + 1,
                            (0, 460) => { if equip == 1 && d.len() == 16 { cx.str(&IMEISV, d, 0, 16)?; } else if equip == 2 && d.len() == 6 { cx.mac(&UEMAC, d, 0)?; } }
                            (0, 462) | (0, 79) => if REG.by_name.contains_key("eap") && d.len() >= 4 { cx.call_named("eap", d); cx.protocol = "DIAMETER"; },
                            _ => {}
                        }
                    }
                    (_, None) => { cx.bytes(&BAD, d, 0, d.len())?; cx.expert(Sev::Warn, "Malformed", "Bad value length for this AVP type"); }
                }
            }
        }
        if whole > l { cx.bytes(&PAD, b, o + l, whole - l)?; }
        cx.close(); o += whole;
    }
    Ok(())
}
/// RFC 6733 Address (family, then address); bare IPv4 and IPv6 addresses also occur.
fn address<'a>(cx: &mut Cx<'a>, d: Buf<'a>, host: bool) -> R<Option<String>> {
    if !host { return Ok(match d.len() { 4 => Some(std::net::Ipv4Addr::from(d.arr::<4>(0)?).to_string()), 16 => Some(std::net::Ipv6Addr::from(d.arr::<16>(0)?).to_string()), _ => None }); }
    if d.len() < 2 { return Ok(None); }
    cx.open(); let f = cx.be(&IP_F, d, 0, 2)?; let l = d.len() - 2;
    let s = match (f, l) {
        (1, 4) => std::net::Ipv4Addr::from(cx.ip4(&IP_4, d, 2)?).to_string(),
        (2, 16) => std::net::Ipv6Addr::from(cx.ip6(&IP_6, d, 2)?).to_string(),
        (8, _) if is_text(&d.d[2..]) => cx.str(&IP_E, d, 2, l)?.to_string(),
        _ => { cx.bytes(&IP_B, d, 2, l)?; hexstr(&d.d[2..]) }
    };
    cx.close(); Ok(Some(s))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn sorted() { assert!(ATTRS.windows(2).all(|w| (w[0].vendor, w[0].code) < (w[1].vendor, w[1].code))); }
    #[test] fn heuristic() { let mut m = vec![1, 0, 0, 32, 0x80, 0, 1, 24, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 22, 0x40, 0, 0, 12, 0, 0, 0, 1]; assert!(ok(&m)); m[4] |= 1; assert!(!ok(&m)); }
}
