// SPDX-License-Identifier: GPL-2.0
/*
 * Amlogic tunnel_sync VFM-to-VideoTunnel synchronization driver (gxlx2_p291 parity)
 *
 * Bridges a VFM frame provider ("tunnel_sync") to VideoTunnel ("tunnel_sync"
 * producer session) with vsync-paced queuing, tsync AV sync updates, and an
 * RT release-fence worker returning displayed frames via vf_put().
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/interrupt.h>
#include <linux/timer.h>
#include <linux/platform_device.h>
#include <linux/of.h>
#include <linux/of_reserved_mem.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/kfifo.h>
#include <linux/kthread.h>
#include <linux/mutex.h>
#include <linux/semaphore.h>
#include <linux/wait.h>
#include <linux/sched.h>
#include <linux/sched/rt.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/sync_file.h>
#include <linux/fence.h>

#include <linux/amlogic/aml_sync_api.h>
#include <linux/amlogic/media/vfm/vframe.h>
#include <linux/amlogic/media/vfm/vframe_provider.h>
#include <linux/amlogic/media/vfm/vframe_receiver.h>
#include <linux/amlogic/media/video_sink/v4lvideo_ext.h>
#include <linux/amlogic/media/video_sink/video.h>
#include <linux/amlogic/media/vout/vinfo.h>
#include <linux/amlogic/media/vout/vout_notify.h>
#include <linux/amlogic/media/frame_sync/tsync.h>
#include <linux/amlogic/media/frame_sync/timestamp.h>
#include <linux/amlogic/media/frame_sync/ptsserv.h>

#include "../videotunnel/uapi/videotunnel.h"
#include "../videotunnel/videotunnel.h"

#define TUNNEL_SYNC_NAME	"tunnel_sync"
#define TUNNEL_SYNC_DEV_ID	"tunnel_sync_dev"
#define TUNNEL_SYNC_POOL_SIZE	8
#define TUNNEL_SYNC_FENCE_MS	250

struct tunnel_sync_buf_item {
	int idx;
	struct file *filp;
	struct file *fence_file;
};

struct tunnel_sync_dev {
	struct class *cls;
	struct device *dev;
	int major;
	int open_count;
	struct platform_device *pdev;
	wait_queue_head_t vt_wait_queue;
	struct semaphore fence_sem;
	int provider_reg;
	int sync_policy;
	int slowsync_repeat_enable;
	int vf_info;
	int freerun_mode;
	u32 vsync_pts_inc;
	struct mutex vt_mutex;
	struct task_struct *queue_task;
	struct task_struct *fence_task;
	int stopping;
	struct vt_session *session;
	int tunnel_id;
	DECLARE_KFIFO_PTR(files_free, struct tunnel_sync_buf_item);
	DECLARE_KFIFO_PTR(files_used, struct tunnel_sync_buf_item);
	DECLARE_KFIFO_PTR(files_all, struct tunnel_sync_buf_item);
	int vsync_tick;
	int active_flag;
	int vsync_pts_inc_upint;
	u32 vsync_stats[6];
	struct vframe_receiver_s vf_recv;
	u64 que_count;
	u64 sync_count;
	u64 peek_count;
	u32 discont_count;
	int vsync_irq;
};

static DEFINE_MUTEX(vts_mutex);
static int enable_discontinue_report;
static struct tunnel_sync_dev vts_device;

static int tunnel_sync_open(struct inode *inode, struct file *file)
{
	vts_device.open_count++;
	pr_info("%s open_count=%d\n", __func__, vts_device.open_count);
	return 0;
}

static int tunnel_sync_release(struct inode *inode, struct file *file)
{
	pr_info("%s\n", __func__);
	return 0;
}

static long tunnel_sync_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	pr_debug("%s cmd=0x%x\n", __func__, cmd);
	return 0;
}

static const struct file_operations tunnel_sync_fops = {
	.owner = THIS_MODULE,
	.open = tunnel_sync_open,
	.release = tunnel_sync_release,
	.unlocked_ioctl = tunnel_sync_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = tunnel_sync_ioctl,
#endif
};

static irqreturn_t vsync_irq_handler(int irq, void *dev_id)
{
	vts_device.vsync_tick = 1;
	wake_up_interruptible(&vts_device.vt_wait_queue);
	return IRQ_HANDLED;
}

static int vout_notify_callback(struct notifier_block *nb, unsigned long event, void *data)
{
	const struct vinfo_s *info;

	if (event != VOUT_EVENT_MODE_CHANGE && event != VOUT_EVENT_MODE_CHANGE_PRE)
		return NOTIFY_OK;

	info = get_current_vinfo();
	if (info && info->sync_duration_num > 0) {
		u32 inc = 90000U * info->sync_duration_den / info->sync_duration_num;
		if (inc > 0)
			vts_device.vsync_pts_inc = inc;
	}
	return NOTIFY_OK;
}

static struct notifier_block vts_vout_notifier = {
	.notifier_call = vout_notify_callback,
};

static ssize_t peek_count_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	return sprintf(buf, "%llu %llu\n", vts_device.peek_count, vts_device.sync_count);
}

static ssize_t sync_count_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	return sprintf(buf, "%llu %llu\n", vts_device.sync_count, vts_device.que_count);
}

static ssize_t que_count_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	return sprintf(buf, "%llu %llu\n", vts_device.que_count, vts_device.sync_count);
}

static ssize_t vf_info_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	return sprintf(buf, "%d\n", vts_device.vf_info);
}

static ssize_t vf_info_store(struct class *cls, struct class_attribute *attr,
			     const char *buf, size_t count)
{
	int val = 0;

	if (kstrtoint(buf, 0, &val) < 0)
		return -EINVAL;
	vts_device.vf_info = val;
	return count;
}

static ssize_t freerun_mode_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	return sprintf(buf, "%d\n", vts_device.freerun_mode);
}

static ssize_t freerun_mode_store(struct class *cls, struct class_attribute *attr,
				  const char *buf, size_t count)
{
	int val = 0;

	if (kstrtoint(buf, 0, &val) < 0)
		return -EINVAL;
	vts_device.freerun_mode = val;
	return count;
}

static ssize_t vsync_pts_inc_upint_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	if (!vts_device.vsync_pts_inc_upint)
		return sprintf(buf, "%d\n", 0);
	return sprintf(buf, "%d,freerun %d,1.25xInc %d,1.12xInc %d,inc+10 %d,1xInc %d\n",
		       vts_device.vsync_pts_inc_upint,
		       vts_device.vsync_stats[0],
		       vts_device.vsync_stats[1],
		       vts_device.vsync_stats[2],
		       vts_device.vsync_stats[3],
		       vts_device.vsync_stats[4]);
}

static ssize_t vsync_pts_inc_upint_store(struct class *cls, struct class_attribute *attr,
					 const char *buf, size_t count)
{
	int val = 0;

	if (kstrtoint(buf, 0, &val) < 0)
		return -EINVAL;
	vts_device.vsync_pts_inc_upint = val;
	return count;
}

static ssize_t slowsync_repeat_enable_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	return sprintf(buf, "%d\n", vts_device.slowsync_repeat_enable);
}

static ssize_t slowsync_repeat_enable_store(struct class *cls, struct class_attribute *attr,
					    const char *buf, size_t count)
{
	int val = 0;

	if (kstrtoint(buf, 0, &val) < 0)
		return -EINVAL;
	vts_device.slowsync_repeat_enable = val;
	return count;
}

static ssize_t sync_policy_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	return sprintf(buf, "%d\n", vts_device.sync_policy);
}

static ssize_t sync_policy_store(struct class *cls, struct class_attribute *attr,
				 const char *buf, size_t count)
{
	int val = 0;

	if (kstrtoint(buf, 0, &val) < 0)
		return -EINVAL;
	vts_device.sync_policy = val;
	return count;
}

static ssize_t enable_discontinue_report_show(struct class *cls, struct class_attribute *attr, char *buf)
{
	return sprintf(buf, "%d\n", enable_discontinue_report);
}

static ssize_t enable_discontinue_report_store(struct class *cls, struct class_attribute *attr,
					       const char *buf, size_t count)
{
	int val = 0;

	if (kstrtoint(buf, 0, &val) < 0)
		return -EINVAL;
	enable_discontinue_report = val;
	return count;
}

static struct class_attribute tunnel_sync_class_attrs[] = {
	__ATTR_RO(peek_count),
	__ATTR_RO(sync_count),
	__ATTR_RO(que_count),
	__ATTR(vf_info, 0644, vf_info_show, vf_info_store),
	__ATTR(freerun_mode, 0644, freerun_mode_show, freerun_mode_store),
	__ATTR(vsync_pts_inc_upint, 0644, vsync_pts_inc_upint_show, vsync_pts_inc_upint_store),
	__ATTR(slowsync_repeat_enable, 0644, slowsync_repeat_enable_show, slowsync_repeat_enable_store),
	__ATTR(sync_policy, 0644, sync_policy_show, sync_policy_store),
	__ATTR(enable_discontinue_report, 0644, enable_discontinue_report_show, enable_discontinue_report_store),
	__ATTR_NULL
};

static struct class tunnel_sync_class = {
	.name = TUNNEL_SYNC_NAME,
	.class_attrs = tunnel_sync_class_attrs,
};

static int fence_task_func(void *arg)
{
	struct sched_param param = { .sched_priority = MAX_RT_PRIO - 1 };

	sched_setscheduler(current, SCHED_FIFO, &param);
	allow_signal(SIGTERM);

	while (down_interruptible(&vts_device.fence_sem) == 0) {
		struct tunnel_sync_buf_item item;
		int popped;

		if (kthread_should_stop() || vts_device.stopping)
			break;

		mutex_lock(&vts_device.vt_mutex);
		popped = kfifo_get(&vts_device.files_used, &item);
		mutex_unlock(&vts_device.vt_mutex);

		if (!popped)
			continue;

		if (item.fence_file) {
			struct sync_file *sf = item.fence_file->private_data;

			if (sf && sf->fence)
				fence_wait_timeout(sf->fence, false,
						   msecs_to_jiffies(TUNNEL_SYNC_FENCE_MS));
			fput(item.fence_file);
			item.fence_file = NULL;
		}

		if (item.filp && item.filp->private_data) {
			struct file_private_data *priv = item.filp->private_data;

			if (priv->vf_p) {
				vf_put(priv->vf_p, TUNNEL_SYNC_NAME);
				priv->vf_p = NULL;
			}
			vf_notify_provider(TUNNEL_SYNC_NAME, VFRAME_EVENT_RECEIVER_PUT, NULL);
		}

		mutex_lock(&vts_device.vt_mutex);
		if (!kfifo_is_full(&vts_device.files_free)) {
			struct tunnel_sync_buf_item back = {
				.idx = 0,
				.filp = item.filp,
				.fence_file = NULL,
			};
			kfifo_put(&vts_device.files_free, back);
		}
		mutex_unlock(&vts_device.vt_mutex);
	}

	return 0;
}

static int queue_task_func(void *arg)
{
	struct sched_param param = { .sched_priority = MAX_RT_PRIO - 2 };

	sched_setscheduler(current, SCHED_FIFO, &param);
	allow_signal(SIGTERM);

	while (!kthread_should_stop()) {
		struct vframe_s *vf;
		struct tunnel_sync_buf_item item;
		struct file *deq_file = NULL;
		struct file *fence_file = NULL;
		struct file_private_data *priv;
		u64 ts_us;
		int ret;

		wait_event_interruptible_timeout(vts_device.vt_wait_queue,
						 vts_device.vsync_tick ||
						 kthread_should_stop() ||
						 vts_device.stopping,
						 msecs_to_jiffies(16));
		vts_device.vsync_tick = 0;

		if (kthread_should_stop() || vts_device.stopping)
			break;

		while ((vf = vf_peek(TUNNEL_SYNC_NAME)) != NULL) {
			vts_device.peek_count++;
			if (kthread_should_stop() || vts_device.stopping)
				break;

			vf = vf_get(TUNNEL_SYNC_NAME);
			if (!vf)
				break;

			vf_notify_provider(TUNNEL_SYNC_NAME, VFRAME_EVENT_RECEIVER_GET, NULL);

			if (tsync_get_mode() == TSYNC_MODE_VMASTER && !vts_device.freerun_mode)
				timestamp_vpts_set(vf->pts);

			mutex_lock(&vts_device.vt_mutex);
			if (!kfifo_get(&vts_device.files_free, &item)) {
				mutex_unlock(&vts_device.vt_mutex);
				ret = vt_dequeue_buffer(vts_device.session, vts_device.tunnel_id,
							&deq_file, &fence_file);
				if (ret != 0 || !deq_file) {
					vf_put(vf, TUNNEL_SYNC_NAME);
					vf_notify_provider(TUNNEL_SYNC_NAME, VFRAME_EVENT_RECEIVER_PUT, NULL);
					break;
				}
				if (fence_file) {
					struct sync_file *sf = fence_file->private_data;
					if (sf && sf->fence)
						fence_wait_timeout(sf->fence, false,
								   msecs_to_jiffies(TUNNEL_SYNC_FENCE_MS));
					fput(fence_file);
					fence_file = NULL;
				}
				priv = deq_file->private_data;
				if (priv && priv->vf_p) {
					vf_put(priv->vf_p, TUNNEL_SYNC_NAME);
					priv->vf_p = NULL;
					vf_notify_provider(TUNNEL_SYNC_NAME, VFRAME_EVENT_RECEIVER_PUT, NULL);
				}
				item.idx = 0;
				item.filp = deq_file;
				item.fence_file = NULL;
			} else {
				mutex_unlock(&vts_device.vt_mutex);
			}

			priv = item.filp ? item.filp->private_data : NULL;
			if (!priv) {
				vf_put(vf, TUNNEL_SYNC_NAME);
				vf_notify_provider(TUNNEL_SYNC_NAME, VFRAME_EVENT_RECEIVER_PUT, NULL);
				continue;
			}

			memcpy(&priv->vf, vf, sizeof(*vf));
			priv->vf_p = vf;
			ts_us = vf->pts_us64 ? vf->pts_us64 : ((u64)vf->pts * 1000ULL / 90ULL);

			ret = vt_queue_buffer(vts_device.session, vts_device.tunnel_id,
					      item.filp, -1, (s64)ts_us);
			if (ret != 0) {
				priv->vf_p = NULL;
				vf_put(vf, TUNNEL_SYNC_NAME);
				vf_notify_provider(TUNNEL_SYNC_NAME, VFRAME_EVENT_RECEIVER_PUT, NULL);
				mutex_lock(&vts_device.vt_mutex);
				kfifo_put(&vts_device.files_free, item);
				mutex_unlock(&vts_device.vt_mutex);
				break;
			}
			vts_device.que_count++;

			deq_file = NULL;
			fence_file = NULL;
			ret = vt_dequeue_buffer(vts_device.session, vts_device.tunnel_id,
						&deq_file, &fence_file);
			if (ret == 0 && deq_file) {
				struct tunnel_sync_buf_item used = {
					.idx = 0,
					.filp = deq_file,
					.fence_file = fence_file,
				};
				mutex_lock(&vts_device.vt_mutex);
				kfifo_put(&vts_device.files_used, used);
				mutex_unlock(&vts_device.vt_mutex);
				vts_device.sync_count++;
				up(&vts_device.fence_sem);
			}
		}
	}

	return 0;
}

void tunnel_sync_vf_reset(int reset_type)
{
	pr_info("%s reset=%d\n", __func__, reset_type);
}
EXPORT_SYMBOL(tunnel_sync_vf_reset);

void vf_tunnel_sync_unreg_provider(void)
{
	struct tunnel_sync_buf_item item;

	tsync_avevent(VIDEO_STOP, 0);

	mutex_lock(&vts_mutex);
	if (vts_device.queue_task) {
		kthread_stop(vts_device.queue_task);
		vts_device.queue_task = NULL;
	}
	vts_device.stopping = 1;
	up(&vts_device.fence_sem);
	if (vts_device.fence_task) {
		kthread_stop(vts_device.fence_task);
		vts_device.fence_task = NULL;
	}
	vts_device.provider_reg = 0;

	while (kfifo_get(&vts_device.files_free, &item)) {
		if (item.filp)
			fput(item.filp);
	}
	while (kfifo_get(&vts_device.files_all, &item)) {
		if (item.filp) {
			v4lvideo_keep_vf(item.filp);
			fput(item.filp);
		}
	}
	while (kfifo_get(&vts_device.files_used, &item)) {
		if (item.fence_file)
			fput(item.fence_file);
		if (item.filp)
			fput(item.filp);
	}

	kfifo_free(&vts_device.files_free);
	kfifo_free(&vts_device.files_all);
	kfifo_free(&vts_device.files_used);

	if (vts_device.session) {
		vt_producer_disconnect(vts_device.session, vts_device.tunnel_id);
		vt_session_destroy(vts_device.session);
		vts_device.session = NULL;
	}
	vts_device.stopping = 0;
	mutex_unlock(&vts_mutex);
}
EXPORT_SYMBOL(vf_tunnel_sync_unreg_provider);

static int tunnel_sync_reg_provider(void)
{
	int i, ret;

	if (vts_device.provider_reg == 1)
		return 0;

	mutex_lock(&vts_mutex);
	vts_device.active_flag = 0;
	vts_device.provider_reg = 1;

	vts_device.session = vt_session_create(TUNNEL_SYNC_NAME);
	if (!vts_device.session) {
		pr_err("%s: vt_session_create failed\n", __func__);
		vts_device.provider_reg = 0;
		mutex_unlock(&vts_mutex);
		return -ENOMEM;
	}

	vts_device.tunnel_id = 0;
	ret = vt_producer_connect(vts_device.session, vts_device.tunnel_id);
	if (ret) {
		pr_err("%s: vt_producer_connect failed (%d)\n", __func__, ret);
		vt_session_destroy(vts_device.session);
		vts_device.session = NULL;
		vts_device.provider_reg = 0;
		mutex_unlock(&vts_mutex);
		return ret;
	}

	if (kfifo_alloc(&vts_device.files_free, TUNNEL_SYNC_POOL_SIZE, GFP_KERNEL))
		goto err_free_fifo;
	if (kfifo_alloc(&vts_device.files_used, TUNNEL_SYNC_POOL_SIZE, GFP_KERNEL))
		goto err_used_fifo;
	if (kfifo_alloc(&vts_device.files_all, TUNNEL_SYNC_POOL_SIZE, GFP_KERNEL))
		goto err_all_fifo;

	for (i = 0; i < TUNNEL_SYNC_POOL_SIZE; i++) {
		struct file *f = v4lvideo_alloc_file();
		struct tunnel_sync_buf_item item = {
			.idx = i,
			.filp = f,
			.fence_file = NULL,
		};
		if (!f)
			break;
		get_file(f);
		kfifo_put(&vts_device.files_free, item);
		kfifo_put(&vts_device.files_all, item);
	}

	vts_device.stopping = 0;
	vts_device.active_flag = 0;
	vts_device.queue_task = kthread_run(queue_task_func, NULL, "tunnel_sync_queue_task");
	vts_device.fence_task = kthread_run(fence_task_func, NULL, "tunnel_sync_fence_task");
	mutex_unlock(&vts_mutex);
	return 0;

err_all_fifo:
	kfifo_free(&vts_device.files_used);
err_used_fifo:
	kfifo_free(&vts_device.files_free);
err_free_fifo:
	vt_producer_disconnect(vts_device.session, vts_device.tunnel_id);
	vt_session_destroy(vts_device.session);
	vts_device.session = NULL;
	vts_device.provider_reg = 0;
	mutex_unlock(&vts_mutex);
	return -ENOMEM;
}

static int tunnel_sync_receiver_event_fun(int type, void *data, void *private_data)
{
	switch (type) {
	case VFRAME_EVENT_PROVIDER_UNREG:
	case VFRAME_EVENT_PROVIDER_LIGHT_UNREG:
		vf_tunnel_sync_unreg_provider();
		break;
	case VFRAME_EVENT_PROVIDER_START:
		tsync_avevent(VIDEO_START, 0);
		break;
	case VFRAME_EVENT_PROVIDER_QUREY_STATE:
		return RECEIVER_ACTIVE;
	case VFRAME_EVENT_PROVIDER_RESET:
		tunnel_sync_vf_reset(0);
		break;
	case VFRAME_EVENT_PROVIDER_REG:
		tunnel_sync_reg_provider();
		break;
	case VFRAME_EVENT_PROVIDER_FR_HINT:
	case VFRAME_EVENT_PROVIDER_FR_END_HINT:
	case VFRAME_EVENT_PROVIDER_VFRAME_READY:
	default:
		break;
	}
	return 0;
}

static const struct vframe_receiver_op_s tunnel_sync_vf_recv_ops = {
	.event_cb = tunnel_sync_receiver_event_fun,
};

static int tunnel_sync_probe(struct platform_device *pdev)
{
	int ret;

	pr_info("%s\n", __func__);
	of_reserved_mem_device_init_by_idx(&pdev->dev, pdev->dev.of_node, 0);

	memset(&vts_device, 0, sizeof(vts_device));
	vts_device.pdev = pdev;
	vts_device.vsync_pts_inc = 1500;
	init_waitqueue_head(&vts_device.vt_wait_queue);
	sema_init(&vts_device.fence_sem, 0);
	mutex_init(&vts_device.vt_mutex);

	ret = __register_chrdev(0, 0, 256, TUNNEL_SYNC_NAME, &tunnel_sync_fops);
	if (ret <= 0) {
		pr_err("%s: __register_chrdev failed (%d)\n", __func__, ret);
		return ret ? ret : -ENODEV;
	}
	vts_device.major = ret;

	ret = class_register(&tunnel_sync_class);
	if (ret < 0) {
		pr_err("%s: class_register failed (%d)\n", __func__, ret);
		__unregister_chrdev(vts_device.major, 0, 256, TUNNEL_SYNC_NAME);
		return ret;
	}
	vts_device.cls = &tunnel_sync_class;

	vts_device.dev = device_create(vts_device.cls, NULL,
				       MKDEV(vts_device.major, 0),
				       NULL, TUNNEL_SYNC_DEV_ID);
	if (IS_ERR(vts_device.dev)) {
		pr_err("%s: device_create failed\n", __func__);
		class_unregister(vts_device.cls);
		__unregister_chrdev(vts_device.major, 0, 256, TUNNEL_SYNC_NAME);
		return -1;
	}

	vf_receiver_init(&vts_device.vf_recv, TUNNEL_SYNC_NAME,
			 &tunnel_sync_vf_recv_ops, NULL);
	vf_reg_receiver(&vts_device.vf_recv);
	vts_device.provider_reg = 0;

	vts_device.vsync_irq = platform_get_irq_byname(pdev, "vsync");
	if (vts_device.vsync_irq >= 0) {
		ret = request_irq(vts_device.vsync_irq, vsync_irq_handler,
				  IRQF_SHARED, TUNNEL_SYNC_NAME, &vts_device);
		if (ret)
			pr_warn("%s: request vsync irq %d failed (%d)\n",
				__func__, vts_device.vsync_irq, ret);
	}

	return 0;
}

static int tunnel_sync_remove(struct platform_device *pdev)
{
	if (vts_device.vsync_irq >= 0)
		free_irq(vts_device.vsync_irq, &vts_device);
	vf_unreg_receiver(&vts_device.vf_recv);
	if (vts_device.queue_task) {
		kthread_stop(vts_device.queue_task);
		vts_device.queue_task = NULL;
	}
	if (vts_device.fence_task) {
		vts_device.stopping = 1;
		up(&vts_device.fence_sem);
		kthread_stop(vts_device.fence_task);
		vts_device.fence_task = NULL;
	}
	if (vts_device.cls) {
		if (!IS_ERR_OR_NULL(vts_device.dev))
			device_destroy(vts_device.cls, MKDEV(vts_device.major, 0));
		class_unregister(vts_device.cls);
	}
	if (vts_device.major > 0)
		__unregister_chrdev(vts_device.major, 0, 256, TUNNEL_SYNC_NAME);
	return 0;
}

static void tunnel_sync_shutdown(struct platform_device *pdev)
{
	pr_info("%s\n", __func__);
}

static const struct of_device_id amlogic_tunnel_sync_dt_match[] = {
	{ .compatible = "amlogic, tunnel_sync", },
	{},
};

static struct platform_driver tunnel_sync_driver = {
	.probe = tunnel_sync_probe,
	.remove = tunnel_sync_remove,
	.shutdown = tunnel_sync_shutdown,
	.driver = {
		.name = TUNNEL_SYNC_NAME,
		.of_match_table = amlogic_tunnel_sync_dt_match,
	},
};

static int __init tunnel_sync_module_init(void)
{
	int ret;

	ret = platform_driver_register(&tunnel_sync_driver);
	if (ret)
		return ret;
	vout_register_client(&vts_vout_notifier);
	return 0;
}

static void __exit tunnel_sync_module_exit(void)
{
	vout_unregister_client(&vts_vout_notifier);
	platform_driver_unregister(&tunnel_sync_driver);
}

module_init(tunnel_sync_module_init);
module_exit(tunnel_sync_module_exit);

MODULE_DESCRIPTION("Amlogic tunnel_sync video tunnel synchronization driver");
MODULE_LICENSE("GPL");
