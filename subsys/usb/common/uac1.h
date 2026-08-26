/*
 * SPDX-FileCopyrightText: Copyright 2026 Antmicro
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief TODO: write
 *
 */

#ifndef ZEPHYR_INCLUDE_USB_USB_UAC1_H_
#define ZEPHYR_INCLUDE_USB_USB_UAC1_H_

#include <zephyr/sys/util.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @defgroup usb_uac1_definitions USB Audio Class 1.0 Definitions
 * @ingroup usb
 * @{
 */

/* A.4 Audio Interface Class Code TODO: check */
#define AUDIO					0x01

/* A.5 Audio Interface Subclass Codes TODO: check */
#define INTERFACE_SUBCLASS_UNDEFINED		0x00
#define AUDIOCONTROL				0x01
#define AUDIOSTREAMING				0x02
#define MIDISTREAMING				0x03

/**
 * @brief Class-Specific AC Interface Header Descriptor (4.3.2)
 */
struct uac1_ac_header_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint16_t bcdADC;
	uint16_t wTotalLength;
	uint8_t bInCollection;
	/* Variable length fields follow:
	 * uint8_t baInterfaceNr[bInCollection];
	 */
} __packed;

/**
 * @brief Input Terminal Descriptor (4.3.2.1)
 */
struct uac1_input_terminal_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bTerminalID;
	uint16_t wTerminalType;
	uint8_t bAssocTerminal;
	uint8_t bNrChannels;
	uint16_t wChannelConfig;
	uint8_t iChannelNames;
	uint8_t iTerminal;
} __packed;


/**
 * @brief Output Terminal Descriptor (4.3.2.2)
 */
struct uac1_output_terminal_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bTerminalID;
	uint16_t wTerminalType;
	uint8_t bAssocTerminal;
	uint8_t bSourceID;
	uint8_t iTerminal;
} __packed;

/**
 * @brief Mixer Unit Descriptor (4.3.2.3)
 */
struct uac1_mixer_unit_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bUnitID;
	uint8_t bNrInPins;
	/* Variable length fields follow:
	 * uint8_t baSourceID[bNrInPins];
	 * uint8_t bNrChannels;
	 * uint16_t bmChannelConfig;
	 * uint8_t iChannelNames;
	 * uint8_t bmControls[(bNrInPins * bNrChannels + 7) / 8];
	 * uint8_t iMixer;
	 */
} __packed;

/**
 * @brief TODO: write
 */
struct uac1_selector_unit_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bUnitID;
	uint8_t bNrInPins;
	/* Variable length fields follow:
	 * uint8_t baSourceID[bNrInPins];
	 * uint8_t iSelector;
	 */
} __packed;

/**
 * @brief Feature Unit Descriptor (4.3.2.5)
 */
struct uac1_feature_unit_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bUnitID;
	uint8_t bSourceID;
	uint8_t bControlSize;
	/* Variable length fields follow:
	 * bmaControls[ch + 1]; where ch is number of logical channels and each element has the size
	 * bControlSize bytes.
	 * uint8_t iFeature;
	 */
} __packed;

/**
 * @brief Processing Unit Descriptor (4.3.2.6)
 */
struct uac1_processing_unit_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bUnitID;
	uint16_t wProcessType;
	uint8_t bNrInPins;
	/* Variable length fields follow:
	 * uint8_t baSourceID[bNrInPins];
	 * uint8_t bNrChannels;
	 * uint16_t wChannelConfig;
	 * uint8_t iChannelNames;
	 * uint8_t bControlSize;
	 * bmaControls[ch], each element has size bControlSize, where ch is number of logical
	 * channels.
	 * uint8_t iFeature;
	 */
} __packed;

/**
 * @brief Extension Unit Descriptor (4.3.2.7)
 */
struct uac1_extension_unit_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bUnitID;
	uint16_t wExtensionCode;
	uint8_t bNrInPins;
	/* Variable length fields follow:
	 * uint8_t baSourceID[bNrInPins];
	 * uint8_t bNrChannels;
	 * uint16_t wChannelConfig;
	 * uint8_t iChannelNames;
	 * uint8_t bControlSize;
	 * uint8_t bmControls[bControlSize];
	 * uint8_t iExtension;
	 */
} __packed;

/**
 * @brief Audio Streaming Interface Descriptor (4.5.2)
 */
struct uac1_as_general_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bTerminalLink;
	uint8_t bDelay;
	uint16_t wFormatTag;
} __packed;

/**
 * @brief Type I Format Type Descriptor (USB Audio Data Formats 2.2.5)
 * TODO: Add definitions for other format types.
 */
struct uac1_format_type_i_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bFormatType;
	uint8_t bNrChannels;
	uint8_t bSubframeSize;
	uint8_t bBitResolution;
	uint8_t bSamFreqType;
} __packed;

/**
 * @brief Class-Specific AS Isochronous Audio Data Endpoint Descriptor (4.6.1.2)
 */
struct uac1_cs_as_iso_endpoint_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bmAttributes;
	uint8_t bLockDelayUnits;
	uint16_t wLockDelay;
} __packed;

/**
 * @brief common Format Type Descriptor
 * TODO: Check if correct.
 */
struct uac1_format_type_common_descriptor {
	uint8_t bLength;
	uint8_t bDescriptorType;
	uint8_t bDescriptorSubtype;
	uint8_t bFormatType;
} __packed;

/**
 * @}
 */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* ZEPHYR_INCLUDE_USB_USB_UAC1_H_ */
