asflags-y=-mfloat-abi=softfp -mfpu=neon

obj-$(CONFIG_AMLOGIC_VIDEOSYNC) += videosync.o
ifeq ($(CONFIG_AMLOGIC_VIDEO_TUNNEL),y)
ifeq ($(CONFIG_AMLOGIC_V4L_VIDEO3),y)
obj-$(CONFIG_AMLOGIC_VIDEOSYNC) += tunnel_sync.o
endif
endif
