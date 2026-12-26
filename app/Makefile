# XMSS Signer: a hardware signer for Solana's stateful post-quantum keys.
# A prototype. Test keys only, never real funds.
#
# Adapted from the Makefile of Ledger's app-btec: (c) 2020 Ledger SAS, Apache License 2.0
# (../NOTICE).
ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif
include $(BOLOS_SDK)/Makefile.defines

APPNAME      = "XMSS Signer"
APPVERSION_M = 0
APPVERSION_N = 0
APPVERSION_P = 1
APPVERSION   = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

VARIANT_PARAM = COIN
VARIANT_VALUES = xmss_signer

# Keys come from the device seed, under Solana's coin type.
APP_LOAD_PARAMS += --path "44'/501'" --curve ed25519

ICONNAME = icons/app.gif
ENABLE_BLUETOOTH = 0
DEBUG ?= 0

# The scheme and the leaf record are the portable core, as tested on a
# desktop. Only the hash and the storage are the device's own (src/).
APP_SOURCE_PATH += src
APP_SOURCE_FILES += ../core/xmss_core.c ../core/xmss_signer.c ../core/squads_vote.c
APP_SOURCE_FILES += ../core/vector_parts.c ../core/vector_migrate.c
INCLUDES_PATH += ../core

include $(BOLOS_SDK)/Makefile.standard_app
