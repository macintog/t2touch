// SPDX-License-Identifier: GPL-2.0-only
/*
 * Typed Apple T2 SEP boot-state publisher for macsmc kernels (Linux 7.3+).
 *
 * Performs the exact one-shot EFMV/EFMS/EFBS SMC transaction used by Apple
 * EFI for a macOS boot, using the kernel's exported macsmc-core API
 * (apple_smc_get_key_info, apple_smc_read, apple_smc_write).
 *
 * A non-macOS T2 boot leaves EFMV at the explicit 0xfe sentinel followed by
 * 31 zero bytes. Requiring that exact pre-state prevents overwriting a valid
 * Apple boot record or replaying after a prior attempt. EFMU and EFRO are
 * deliberately left untouched: EFI owns those platform identifiers.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dmi.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/mfd/macsmc.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/platform_device.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/types.h>
#include <linux/unaligned.h>

#define T2_EFMV_KEY		SMC_KEY(EFMV)
#define T2_EFMS_KEY		SMC_KEY(EFMS)
#define T2_EFBS_KEY		SMC_KEY(EFBS)
#define T2_EFMV_LENGTH		32
#define T2_EFM_STATE_LENGTH	1
#define T2_EFBS_COMMIT		0x11
#define T2_EFMS_TIMEOUT_MSECS	40000
#define T2_EFMS_POLL_MSECS	10

enum t2_sep_boot_state_result {
	T2_SEP_BOOT_STATE_DISABLED,
	T2_SEP_BOOT_STATE_READY,
	T2_SEP_BOOT_STATE_NOT_APPLICABLE,
	T2_SEP_BOOT_STATE_REJECTED,
	T2_SEP_BOOT_STATE_FAILED,
	T2_SEP_BOOT_STATE_COMMIT_UNCERTAIN,
	T2_SEP_BOOT_STATE_RESPONSE_RECEIVED,
};

static bool publish;
module_param(publish, bool, 0444);
MODULE_PARM_DESC(publish,
	"Publish the typed T2 SEP versioned-app boot state once at load");

static bool probe;
module_param(probe, bool, 0444);
MODULE_PARM_DESC(probe,
	"Run read-only preflight checks without writing any SMC keys");

static unsigned int epoch_major = 1;
module_param(epoch_major, uint, 0444);
MODULE_PARM_DESC(epoch_major, "T2 SEP versioned-app epoch major byte");

static unsigned int epoch_minor;
module_param(epoch_minor, uint, 0444);
MODULE_PARM_DESC(epoch_minor, "T2 SEP versioned-app epoch minor byte");

static enum t2_sep_boot_state_result boot_state_result = T2_SEP_BOOT_STATE_DISABLED;
static u8 boot_policy_result;

static int result_param_get(char *buffer, const struct kernel_param *kp)
{
	const char *label;

	switch (boot_state_result) {
	case T2_SEP_BOOT_STATE_DISABLED:
		label = "disabled";
		break;
	case T2_SEP_BOOT_STATE_READY:
		label = "ready";
		break;
	case T2_SEP_BOOT_STATE_NOT_APPLICABLE:
		label = "not-applicable";
		break;
	case T2_SEP_BOOT_STATE_REJECTED:
		label = "rejected";
		break;
	case T2_SEP_BOOT_STATE_FAILED:
		label = "failed";
		break;
	case T2_SEP_BOOT_STATE_COMMIT_UNCERTAIN:
		label = "commit-uncertain";
		break;
	case T2_SEP_BOOT_STATE_RESPONSE_RECEIVED:
		return sysfs_emit(buffer, "response-received:%u\n",
				  boot_policy_result);
	default:
		label = "invalid";
		break;
	}

	return sysfs_emit(buffer, "%s\n", label);
}

static const struct kernel_param_ops result_param_ops = {
	.get = result_param_get,
};

module_param_cb(result, &result_param_ops, NULL, 0444);
MODULE_PARM_DESC(result, "Outcome of the one-shot T2 SEP boot-state transaction");

static int match_app0001_device(struct device *dev, const void *data)
{
	return strncmp(dev_name(dev), "APP0001:", 8) == 0;
}

static int parse_t2_bridge_version(u32 version[6])
{
	const char *bios_version = dmi_get_system_info(DMI_BIOS_VERSION);
	const char *ibridge;
	char trailing;

	if (!bios_version)
		return -ENODEV;

	ibridge = strstr(bios_version, "(iBridge: ");
	if (!ibridge)
		return -ENODEV;

	/* Reject a partial parse and any unparsed suffix after the closing ')'. */
	if (sscanf(ibridge, "(iBridge: %u.%u.%u.%u.%u,%u)%c",
		   &version[0], &version[1], &version[2],
		   &version[3], &version[4], &version[5],
		   &trailing) != 6)
		return -EINVAL;

	return 0;
}

static int smc_read_exact(struct apple_smc *smc, smc_key key, void *buf, size_t size)
{
	int ret;

	ret = apple_smc_read(smc, key, buf, size);
	if (ret < 0)
		return ret;
	if ((size_t)ret != size)
		return -EIO;
	return 0;
}

static int smc_write_exact(struct apple_smc *smc, smc_key key, const void *buf, size_t size)
{
	int ret;

	ret = apple_smc_write(smc, key, buf, size);
	if (ret < 0)
		return ret;
	if (ret > 0 && (size_t)ret != size)
		return -EIO;
	return 0;
}

static int check_smc_key_size(struct apple_smc *smc, smc_key key, u8 expected_size)
{
	struct apple_smc_key_info info = { };
	int ret;

	ret = apple_smc_get_key_info(smc, key, &info);
	if (ret < 0)
		return ret;
	if (info.size != expected_size)
		return -EPROTO;
	return 0;
}

static int run_boot_state_transaction(struct apple_smc *smc, bool read_only)
{
	u8 efmv[T2_EFMV_LENGTH] = { 0 };
	u8 efms = 0;
	const u8 efbs = T2_EFBS_COMMIT;
	u32 version[6];
	unsigned long deadline;
	unsigned int i;
	int ret;

	if (epoch_major > U8_MAX || epoch_minor > U8_MAX) {
		boot_state_result = T2_SEP_BOOT_STATE_REJECTED;
		return -ERANGE;
	}

	ret = parse_t2_bridge_version(version);
	if (ret) {
		boot_state_result = T2_SEP_BOOT_STATE_REJECTED;
		return ret;
	}

	ret = check_smc_key_size(smc, T2_EFMV_KEY, T2_EFMV_LENGTH);
	if (ret == -EPROTO)
		goto rejected;
	if (ret)
		goto failed;

	ret = check_smc_key_size(smc, T2_EFMS_KEY, T2_EFM_STATE_LENGTH);
	if (ret == -EPROTO)
		goto rejected;
	if (ret)
		goto failed;

	ret = check_smc_key_size(smc, T2_EFBS_KEY, T2_EFM_STATE_LENGTH);
	if (ret == -EPROTO)
		goto rejected;
	if (ret)
		goto failed;

	ret = smc_read_exact(smc, T2_EFMV_KEY, efmv, sizeof(efmv));
	if (ret)
		goto failed;

	if (efmv[0] != 0xfe || memchr_inv(&efmv[1], 0, sizeof(efmv) - 1)) {
		ret = -EALREADY;
		goto rejected;
	}

	if (read_only) {
		boot_state_result = T2_SEP_BOOT_STATE_READY;
		pr_info("probe ready for bridgeOS %u.%u.%u.%u.%u,%u epoch %u.%u; nothing written\n",
			version[0], version[1], version[2], version[3],
			version[4], version[5], epoch_major, epoch_minor);
		return 0;
	}

	efmv[0] = 1;
	efmv[1] = epoch_major;
	efmv[2] = epoch_minor;
	for (i = 0; i < ARRAY_SIZE(version); i++)
		put_unaligned_le32(version[i], &efmv[4 + i * sizeof(u32)]);

	ret = smc_write_exact(smc, T2_EFMV_KEY, efmv, sizeof(efmv));
	if (ret)
		goto commit_uncertain;

	/* Apple EFI clears EFMS before committing EFBS. */
	ret = smc_write_exact(smc, T2_EFMS_KEY, &efms, T2_EFM_STATE_LENGTH);
	if (ret)
		goto commit_uncertain;

	ret = smc_write_exact(smc, T2_EFBS_KEY, &efbs, T2_EFM_STATE_LENGTH);
	if (ret)
		goto commit_uncertain;

	deadline = jiffies + msecs_to_jiffies(T2_EFMS_TIMEOUT_MSECS);
	for (;;) {
		ret = smc_read_exact(smc, T2_EFMS_KEY, &efms,
				     T2_EFM_STATE_LENGTH);
		if (ret)
			goto commit_uncertain;
		if (efms)
			break;
		if (time_after_eq(jiffies, deadline)) {
			ret = -ETIMEDOUT;
			goto commit_uncertain;
		}
		msleep(T2_EFMS_POLL_MSECS);
	}

	boot_policy_result = efms;
	boot_state_result = T2_SEP_BOOT_STATE_RESPONSE_RECEIVED;
	pr_info("received T2 SEP boot-policy response %u for bridgeOS %u.%u.%u.%u.%u,%u epoch %u.%u\n",
		efms, version[0], version[1], version[2], version[3],
		version[4], version[5], epoch_major, epoch_minor);
	return 0;

commit_uncertain:
	boot_state_result = T2_SEP_BOOT_STATE_COMMIT_UNCERTAIN;
	pr_err("T2 SEP boot-state transaction outcome is uncertain (%d); do not retry before reboot\n",
	       ret);
	return ret;

rejected:
	boot_state_result = T2_SEP_BOOT_STATE_REJECTED;
	return ret;

failed:
	boot_state_result = T2_SEP_BOOT_STATE_FAILED;
	return ret;
}

static int __init t2_sep_boot_state_init(void)
{
	struct device_driver *drv;
	struct device *dev = NULL;
	struct device *extra = NULL;
	struct apple_smc *smc;
	int ret;

	if (!publish && !probe) {
		boot_state_result = T2_SEP_BOOT_STATE_DISABLED;
		return 0;
	}

	if (publish && probe) {
		boot_state_result = T2_SEP_BOOT_STATE_REJECTED;
		pr_warn("publish and probe are mutually exclusive\n");
		return 0;
	}

	drv = driver_find("macsmc-acpi", &platform_bus_type);
	if (!drv) {
		boot_state_result = T2_SEP_BOOT_STATE_NOT_APPLICABLE;
		pr_warn("macsmc-acpi driver is not loaded\n");
		return 0;
	}

	dev = driver_find_device(drv, NULL, NULL, match_app0001_device);
	if (!dev) {
		boot_state_result = T2_SEP_BOOT_STATE_NOT_APPLICABLE;
		pr_warn("no APP0001 device bound to macsmc-acpi\n");
		return 0;
	}

	extra = driver_find_device(drv, dev, NULL, match_app0001_device);
	if (extra) {
		put_device(extra);
		put_device(dev);
		boot_state_result = T2_SEP_BOOT_STATE_REJECTED;
		pr_warn("multiple APP0001 devices bound to macsmc-acpi; refusing ambiguous SMC target\n");
		return 0;
	}

	device_lock(dev);
	if (dev->driver != drv) {
		device_unlock(dev);
		put_device(dev);
		boot_state_result = T2_SEP_BOOT_STATE_NOT_APPLICABLE;
		pr_warn("macsmc-acpi unbound before transaction\n");
		return 0;
	}

	smc = dev_get_drvdata(dev);
	if (!smc) {
		device_unlock(dev);
		put_device(dev);
		boot_state_result = T2_SEP_BOOT_STATE_FAILED;
		pr_warn("macsmc-acpi device has no apple_smc handle\n");
		return 0;
	}

	ret = run_boot_state_transaction(smc, probe);
	device_unlock(dev);
	put_device(dev);

	if (ret)
		pr_warn("T2 SEP boot-state transaction stopped without a confirmed response: %d\n",
			ret);

	/*
	 * Stay loaded so /sys/module/t2_sep_boot_state/parameters/result remains
	 * readable for fail-closed installer gates and post-mortem diagnostics.
	 */
	return 0;
}

static void __exit t2_sep_boot_state_exit(void)
{
}

module_init(t2_sep_boot_state_init);
module_exit(t2_sep_boot_state_exit);

MODULE_AUTHOR("T2Touch Contributors");
MODULE_DESCRIPTION("Apple T2 SEP boot-state publisher for macsmc kernels");
MODULE_LICENSE("GPL v2");
MODULE_SOFTDEP("pre: macsmc-acpi");
