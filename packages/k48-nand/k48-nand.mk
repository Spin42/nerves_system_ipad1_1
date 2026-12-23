################################################################################
#
# k48-nand
#
################################################################################

K48_NAND_VERSION = 1
K48_NAND_SITE = $(NERVES_DEFCONFIG_DIR)/packages/k48-nand/src
K48_NAND_SITE_METHOD = local
K48_NAND_LICENSE = GPL-2.0

# k48yaftl includes k48nandw.c, which includes k48nand.c.
define K48_NAND_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra -Wno-unused-parameter -DK48NAND_NEON \
		$(TARGET_LDFLAGS) -o $(@D)/k48nand $(@D)/k48nand.c $(@D)/k48aes-neon.S
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra -Wno-unused-parameter -Wno-unused-function \
		-DK48NAND_NEON $(TARGET_LDFLAGS) -o $(@D)/k48yaftl $(@D)/k48yaftl.c $(@D)/k48aes-neon.S
endef

define K48_NAND_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/k48nand $(TARGET_DIR)/usr/sbin/k48nand
	$(INSTALL) -D -m 0755 $(@D)/k48yaftl $(TARGET_DIR)/usr/sbin/k48yaftl
endef

$(eval $(generic-package))
