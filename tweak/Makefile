THEOS_PACKAGE_SCHEME = rootless
TARGET = iphone:clang:16.5:15.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = sberpackdump

sberpackdump_FILES = Tweak.mm fishhook.c
sberpackdump_CFLAGS = -fobjc-arc -Wno-format-nonliteral
sberpackdump_FRAMEWORKS = Foundation

include $(THEOS_MAKE_PATH)/library.mk
