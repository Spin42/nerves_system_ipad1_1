################################################################################
#
# mesa-sgx
#
################################################################################

MESA_SGX_VERSION = 26.2.5
MESA_SGX_SOURCE = mesa-$(MESA_SGX_VERSION).tar.xz
MESA_SGX_SITE = https://archive.mesa3d.org
MESA_SGX_LICENSE = MIT, SGI, Khronos
MESA_SGX_LICENSE_FILES = docs/license.rst licenses/MIT licenses/SGI-B-2.0
MESA_SGX_INSTALL_STAGING = YES
MESA_SGX_PROVIDES = libegl libgbm libgles

# The sgx driver, as a patch to this Mesa version, and the microkernel.
MESA_SGX_PORT = https://raw.githubusercontent.com/isaacjamessss/iphone3-3-android-mesa/9f9698689082a80c317b4fa5e4dad6f8d35c36c0
MESA_SGX_PATCH = $(MESA_SGX_PORT)/mesa/mesa-$(MESA_SGX_VERSION)-sgx.patch
MESA_SGX_EXTRA_DOWNLOADS = $(MESA_SGX_PORT)/boot/initrd/lib/firmware/powervr_sgx/sgx535_ukernel.bin

MESA_SGX_DEPENDENCIES = \
	host-bison \
	host-flex \
	host-python-mako \
	host-python-pyyaml \
	expat \
	libdrm \
	zlib

MESA_SGX_CONF_OPTS = \
	-Dgallium-drivers=sgx \
	-Dvulkan-drivers= \
	-Dplatforms= \
	-Degl=enabled \
	-Dgbm=enabled \
	-Dgles1=enabled \
	-Dgles2=enabled \
	-Dglvnd=disabled \
	-Dglx=disabled \
	-Dlibunwind=disabled \
	-Dllvm=disabled \
	-Dopengl=false \
	-Dshared-glapi=enabled \
	-Dvalgrind=disabled \
	-Dzstd=disabled

define MESA_SGX_INSTALL_FIRMWARE
	$(INSTALL) -D -m 0644 $(MESA_SGX_DL_DIR)/sgx535_ukernel.bin \
		$(TARGET_DIR)/lib/firmware/powervr_sgx/sgx535_ukernel.bin
endef
MESA_SGX_POST_INSTALL_TARGET_HOOKS += MESA_SGX_INSTALL_FIRMWARE

$(eval $(meson-package))
