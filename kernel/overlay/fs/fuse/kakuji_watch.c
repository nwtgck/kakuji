// SPDX-License-Identifier: GPL-2.0-only
/* Included by virtio_fs.c for the private Kakuji board. The "shares" device
 * reports changes made outside this Linux instance. Local operations already
 * go through the VFS. Linux owns marks, permissions and event delivery.
 */
#include <linux/fsnotify.h>
#include <linux/xarray.h>

static struct file_system_type virtio_fs_type;
static DEFINE_MUTEX(kakuji_watch_lock);

/* Private FUSE requests, negotiated by the first ADD (ENOSYS on devices
 * without a source of external changes). The guest is always little-endian.
 */
#define KAKUJI_WATCH_ADD   0x4b570001
#define KAKUJI_WATCH_DEL   0x4b570002
#define KAKUJI_WATCH_READ  0x4b570003
#define KAKUJI_BATCH       28

struct kakuji_change {
	u64 node, token;
	u32 mask, cookie;
	char name[256];
};

struct kakuji_watch {
	struct inode *inode;
	u64 token;
};

struct kakuji_watch_set {
	struct delayed_work work;
	struct fuse_mount *fm;
	struct xarray nodes;
	unsigned int count;
	u64 serial;
	u32 from, cookie;
};

/* A config interrupt and the final release of an inode mark can both
 * arrive while unmounting. Unpublish the work item before draining it.
 */
static DEFINE_SPINLOCK(kakuji_wake_lock);

static void kakuji_wake(struct virtio_fs *fs, struct inode *released)
{
	unsigned long flags;
	struct kakuji_watch_set *set;

	spin_lock_irqsave(&kakuji_wake_lock, flags);
	set = fs->watch_set;
	if (set) {
		/* Queue only the affected node. A host event or a close should
		 * not walk every inode in a large development tree.
		 */
		if (released)
			xa_set_mark(&set->nodes, get_node_id(released), XA_MARK_0);
		schedule_delayed_work(&set->work, 0);
	}
	spin_unlock_irqrestore(&kakuji_wake_lock, flags);
}

static void kakuji_watch_changed(struct virtio_device *vdev)
{
	struct virtio_fs *fs = vdev->priv;

	if (fs)
		kakuji_wake(fs, NULL);
}

void kakuji_release_share_mark(struct inode *inode);

void kakuji_release_share_mark(struct inode *inode)
{
	if (inode->i_sb->s_type == &virtio_fs_type)
		kakuji_wake(get_fuse_conn(inode)->chan->iq.priv, inode);
}

static int kakuji_watch_request(struct fuse_mount *fm, u32 op, u64 node,
				u64 token, struct kakuji_change *changes)
{
	FUSE_ARGS(args);

	args.opcode = op;
	args.nodeid = node;
	if (changes) {
		args.out_argvar = true;
		args.out_numargs = 1;
		args.out_args[0].size = KAKUJI_BATCH * sizeof(*changes);
		args.out_args[0].value = changes;
	} else {
		args.in_numargs = 1;
		args.in_args[0].size = sizeof(token);
		args.in_args[0].value = &token;
	}
	return fuse_simple_request(fm, &args);
}

static void kakuji_watch_drop(struct kakuji_watch_set *set,
			       struct kakuji_watch *watch)
{
	u64 node = get_node_id(watch->inode);

	xa_erase(&set->nodes, node);
	set->count--;
	kakuji_watch_request(set->fm, KAKUJI_WATCH_DEL, node, watch->token, NULL);
	iput(watch->inode);
	kfree(watch);
}

static void kakuji_watch_event(struct kakuji_watch_set *set,
				struct kakuji_change *change)
{
	struct kakuji_watch *watch;
	struct inode *inode;
	u32 mask = change->mask, cookie = 0;
	struct qstr name = QSTR_INIT(change->name,
				     strnlen(change->name, sizeof(change->name)));

	/* Never hold the registration mutex when fsnotify may free a oneshot
	 * mark. A delayed reply must not be delivered to a recycled node.
	 */
	mutex_lock(&kakuji_watch_lock);
	watch = xa_load(&set->nodes, change->node);
	inode = watch && watch->token == change->token ? igrab(watch->inode) : NULL;
	mutex_unlock(&kakuji_watch_lock);
	if (!inode)
		return;
	if (!name.len) {
		switch (mask) {
		case FS_MODIFY:
		case FS_CLOSE_WRITE:
		case FS_ATTRIB:
		case FS_MOVE_SELF:
			fsnotify_inode(inode, mask);
			break;
		case FS_DELETE_SELF:
			fsnotify_inoderemove(inode);
			break;
		case FS_IN_IGNORED:
			fsnotify_inode_delete(inode);
			break;
		}
		goto out;
	}
	if (!S_ISDIR(inode->i_mode) || name.len >= sizeof(change->name) ||
	    strchr(change->name, '/') || !strcmp(change->name, ".") ||
	    !strcmp(change->name, ".."))
		goto out;
	switch (mask & ~FS_ISDIR) {
	case FS_MOVED_FROM:
		set->from = change->cookie;
		cookie = set->cookie = fsnotify_get_cookie();
		break;
	case FS_MOVED_TO:
		cookie = set->from && set->from == change->cookie ?
			set->cookie : fsnotify_get_cookie();
		set->from = 0;
		break;
	case FS_CREATE:
	case FS_DELETE:
		break;
	case FS_MODIFY:
	case FS_ATTRIB:
	case FS_CLOSE_WRITE:
		/* Never look up a replacement inode or replay this event to a
		 * child mark. Direct inode watches have their own host records.
		 */
		fsnotify(mask | FS_EVENT_ON_CHILD, inode, FSNOTIFY_EVENT_INODE,
			 inode, &name, NULL, 0);
		goto out;
	default:
		goto out;
	}
	fsnotify_name(mask, inode, FSNOTIFY_EVENT_INODE, inode, &name, cookie);
out:
	iput(inode);
}

static void kakuji_watch_work(struct work_struct *work)
{
	struct kakuji_watch_set *set =
		container_of(to_delayed_work(work), struct kakuji_watch_set, work);
	struct kakuji_watch *watch;
	struct kakuji_change *changes;
	unsigned long node;
	int bytes = -ENOMEM, i;

	mutex_lock(&kakuji_watch_lock);
	/* rm_watch, close and implicit removal all clear the aggregate mask.
	 * The extra inode reference prevents reuse until the device is told.
	 */
	xa_for_each_marked(&set->nodes, node, watch, XA_MARK_0) {
		xa_clear_mark(&set->nodes, node, XA_MARK_0);
		if (!READ_ONCE(watch->inode->i_fsnotify_mask))
			kakuji_watch_drop(set, watch);
	}
	if (!set->count) {
		mutex_unlock(&kakuji_watch_lock);
		return;
	}
	mutex_unlock(&kakuji_watch_lock);

	changes = kmalloc_array(KAKUJI_BATCH, sizeof(*changes), GFP_KERNEL);
	if (changes) {
		bytes = kakuji_watch_request(set->fm, KAKUJI_WATCH_READ,
					     FUSE_ROOT_ID, 0, changes);
		if (bytes > 0 && bytes <= KAKUJI_BATCH * sizeof(*changes) &&
		    !(bytes % sizeof(*changes))) {
			for (i = 0; i < bytes / sizeof(*changes); i++)
				kakuji_watch_event(set, &changes[i]);
		}
		kfree(changes);
	}
	/* Retry a failed transfer only. A successful read rearms the device. */
	if (bytes < 0)
		schedule_delayed_work(&set->work, msecs_to_jiffies(50));
}

int kakuji_add_share_mark(struct fsnotify_mark *mark, struct inode *inode);

int kakuji_add_share_mark(struct fsnotify_mark *mark, struct inode *inode)
{
	struct virtio_fs *fs;
	struct kakuji_watch_set *set;
	struct kakuji_watch *watch;
	u64 node;
	int err;

	if (inode->i_sb->s_type != &virtio_fs_type ||
	    !(S_ISREG(inode->i_mode) || S_ISDIR(inode->i_mode)))
		return fsnotify_add_inode_mark_locked(mark, inode, 0);
	fs = get_fuse_conn(inode)->chan->iq.priv;
	node = get_node_id(inode);
	if (strcmp(fs->tag, "shares") || !(node & BIT_ULL(62)))
		return fsnotify_add_inode_mark_locked(mark, inode, 0);

	guard(mutex)(&kakuji_watch_lock);
	set = fs->watch_set;
	if (!set) {
		set = kzalloc_obj(*set);
		if (!set)
			return -ENOMEM;
		xa_init(&set->nodes);
		INIT_DELAYED_WORK(&set->work, kakuji_watch_work);
		set->fm = get_fuse_mount(inode);
		spin_lock_irq(&kakuji_wake_lock);
		fs->watch_set = set;
		spin_unlock_irq(&kakuji_wake_lock);
	}
	watch = xa_load(&set->nodes, node);
	if (watch) {
		if (READ_ONCE(watch->inode->i_fsnotify_mask))
			return fsnotify_add_inode_mark_locked(mark, inode, 0);
		kakuji_watch_drop(set, watch);
	}
	/* Linux charges inotify registrations, and WATCH_ADD checks the
	 * launcher's separate budget for shared inodes and their ancestors.
	 */
	watch = kzalloc_obj(*watch);
	if (!watch)
		return -ENOMEM;
	watch->token = ++set->serial;
	err = xa_insert(&set->nodes, node, watch, GFP_KERNEL);
	if (err) {
		kfree(watch);
		return err;
	}
	err = kakuji_watch_request(set->fm, KAKUJI_WATCH_ADD, node, watch->token, NULL);
	if (err) {
		xa_erase(&set->nodes, node);
		kfree(watch);
		if (err == -ENOSYS || err == -EOPNOTSUPP)
			return fsnotify_add_inode_mark_locked(mark, inode, 0);
		return err;
	}
	ihold(inode);
	watch->inode = inode;
	set->count++;
	err = fsnotify_add_inode_mark_locked(mark, inode, 0);
	if (err)
		kakuji_watch_drop(set, watch);
	return err;
}

static void kakuji_watch_stop(struct fuse_mount *fm)
{
	struct virtio_fs *fs = fm->fc->chan->iq.priv;
	struct kakuji_watch_set *set = fs->watch_set;
	struct kakuji_watch *watch;
	unsigned long node;

	if (!set)
		return;
	spin_lock_irq(&kakuji_wake_lock);
	fs->watch_set = NULL;
	spin_unlock_irq(&kakuji_wake_lock);
	cancel_delayed_work_sync(&set->work);
	xa_for_each(&set->nodes, node, watch)
		kakuji_watch_drop(set, watch);
	xa_destroy(&set->nodes);
	kfree(set);
}
