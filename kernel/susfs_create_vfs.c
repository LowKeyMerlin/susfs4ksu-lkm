/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_create_vfs.c - VFS primitives for the create gate
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/mount.h>
#include <linux/security.h>
#include <linux/sched.h>
#include <linux/err.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/mnt_idmapping.h>
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
#include <linux/user_namespace.h>
#endif

#include "susfs.h"
#include "symbol_resolver.h"
#include "susfs_log.h"
#include "susfs_create_vfs.h"

static struct filename *(*create_getname_fn)(const char __user *name, int flags, int *empty);
static int (*create_filename_lookup_fn)(int dfd, struct filename *name, unsigned flags,
                                        struct path *path, struct path *root);
static void (*create_putname_fn)(struct filename *name);
static int (*create_filename_parentat_fn)(int dfd, struct filename *name,
                                          unsigned int flags, struct path *parent,
                                          struct qstr *last, int *type,
                                          const struct path *root);
static struct dentry *(*create_lookup_one_qstr_excl_fn)(const struct qstr *name,
                                                        struct dentry *base,
                                                        unsigned int flags);
static char *(*create_d_path_fn)(const struct path *path, char *buf, int buflen);
static int (*create_security_path_mkdir_fn)(const struct path *path,
                                            struct dentry *dentry, umode_t mode);
static void (*create_done_path_create_fn)(struct path *path, struct dentry *dentry);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int (*create_vfs_mkdir_fn)(struct mnt_idmap *idmap, struct inode *dir,
                                  struct dentry *dentry, umode_t mode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int (*create_vfs_mkdir_fn)(struct user_namespace *mnt_userns,
                                  struct inode *dir, struct dentry *dentry,
                                  umode_t mode);
#else
static int (*create_vfs_mkdir_fn)(struct inode *dir, struct dentry *dentry,
                                  umode_t mode);
#endif
static bool create_takeover_ready;

int susfs_create_vfs_init(void)
{
	create_getname_fn = (void *)find_kernel_symbol_exact("getname_flags");
	create_filename_lookup_fn = (void *)find_kernel_symbol_exact("filename_lookup");
	create_putname_fn = (void *)find_kernel_symbol_exact("putname");
	if (!create_getname_fn || !create_filename_lookup_fn || !create_putname_fn) {
		pr_warn("create_gate: missing getname_flags/filename_lookup/putname - the create family keeps answering the kernel's own way\n");
		return -ENOENT;
	}

	create_filename_parentat_fn = (void *)find_kernel_symbol_exact("filename_parentat");
	if (!create_filename_parentat_fn)
		create_filename_parentat_fn = (void *)find_kernel_symbol_exact("__filename_parentat");
	create_lookup_one_qstr_excl_fn = (void *)find_kernel_symbol_exact("lookup_one_qstr_excl");
	create_d_path_fn = (void *)find_kernel_symbol_exact("d_path");
	create_security_path_mkdir_fn = (void *)find_kernel_symbol_exact("security_path_mkdir");
	create_done_path_create_fn = (void *)find_kernel_symbol_exact("done_path_create");
	create_vfs_mkdir_fn = (void *)find_kernel_symbol_exact("vfs_mkdir");
	create_takeover_ready = create_filename_parentat_fn &&
				create_lookup_one_qstr_excl_fn &&
				create_done_path_create_fn &&
				create_vfs_mkdir_fn;
	if (!create_takeover_ready)
		pr_warn("create_gate: mkdirat takeover unavailable (parentat=%px lookup_one=%px done_path_create=%px vfs_mkdir=%px)\n",
			create_filename_parentat_fn, create_lookup_one_qstr_excl_fn,
			create_done_path_create_fn, create_vfs_mkdir_fn);
	else
		SUSFS_LOGI("create_gate: mkdirat takeover armed (path_mkdir=%s)\n",
			   create_security_path_mkdir_fn ? "yes" : "no");
	return 0;
}

bool susfs_create_vfs_takeover_ready(void)
{
	return create_takeover_ready;
}

/* A resolver on the wrong symbol can answer an errno such as 0xFFFFFFFE, which is neither NULL nor
 * an ERR_PTR on 64 bits. A real filename is a kernel address, and arm64 kernel addresses have the top
 * bit set. TASK_SIZE_MAX is not defined on every arm64 kernel, so the bit is tested instead. */
static bool create_kernel_ptr(const void *p)
{
	return (long)p < 0;
}

static __nocfi noinline struct filename *create_getname(const char __user *name)
{
	struct filename *ret = create_getname_fn(name, 0, NULL);

	if (IS_ERR(ret))
		return ret;
	if (!create_kernel_ptr(ret)) {
		pr_warn_once("create_gate: getname_flags answered %px, not a filename, so the symbol is the wrong one\n", ret);
		return ERR_PTR(-EOPNOTSUPP);
	}
	return ret;
}

struct filename *susfs_create_vfs_getname(const char __user *name)
{
	return create_getname(name);
}

static __nocfi noinline int create_lookup(int dfd, struct filename *name,
                                          struct path *path)
{
	return create_filename_lookup_fn(dfd, name, 0, path, NULL);
}

int susfs_create_vfs_lookup(int dfd, struct filename *name, struct path *path)
{
	return create_lookup(dfd, name, path);
}

static __nocfi noinline void create_putname(struct filename *name)
{
	create_putname_fn(name);
}

void susfs_create_vfs_putname_after_lookup(struct filename *name)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
	(void)name;	/* filename_lookup() consumed it through 5.14 */
#else
	create_putname(name);
#endif
}

void susfs_create_vfs_path_put(struct path *path)
{
	path_put(path);
}

void susfs_create_vfs_parent_permission(struct inode *dir)
{
	if (!dir)
		return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	(void)inode_permission(&nop_mnt_idmap, dir, MAY_WRITE | MAY_EXEC);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	(void)inode_permission(&init_user_ns, dir, MAY_WRITE | MAY_EXEC);
#else
	(void)inode_permission(dir, MAY_WRITE | MAY_EXEC);
#endif
}

static umode_t create_strip_umask(struct inode *dir, umode_t mode)
{
	if (!IS_POSIXACL(dir))
		mode &= ~current_umask();
	return mode;
}

static __nocfi noinline int create_security_mkdir(const struct path *path,
                                                  struct dentry *dentry, umode_t mode)
{
	if (!create_security_path_mkdir_fn)
		return 0;
	return create_security_path_mkdir_fn(path, dentry, mode);
}

static __nocfi noinline int create_vfs_mkdir(struct path *path,
                                             struct dentry *dentry, umode_t mode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return create_vfs_mkdir_fn(mnt_idmap(path->mnt), d_inode(path->dentry),
				   dentry, mode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return create_vfs_mkdir_fn(mnt_user_ns(path->mnt), d_inode(path->dentry),
				   dentry, mode);
#else
	return create_vfs_mkdir_fn(d_inode(path->dentry), dentry, mode);
#endif
}

static __nocfi noinline void create_done_path(struct path *path, struct dentry *dentry)
{
	create_done_path_create_fn(path, dentry);
}

static __nocfi noinline char *create_d_path(const struct path *path, char *buf, int buflen)
{
	return create_d_path_fn(path, buf, buflen);
}

/* dir, a slash if it does not end in one, and last. */
static int create_join_path(const char *dir, const char *last, size_t last_len,
			    char *buf, size_t len)
{
	size_t n = strlen(dir);

	if (n + 1 + last_len + 1 > len)
		return -ENAMETOOLONG;
	memcpy(buf, dir, n);
	if (!n || buf[n - 1] != '/')
		buf[n++] = '/';
	memcpy(buf + n, last, last_len);
	buf[n + last_len] = '\0';
	return 0;
}

/* Through 5.14 filename_parentat() returns the struct filename (an ERR_PTR on failure, after it has put
 * the name itself) instead of an int, and takes no root argument. Read as an int, the pointer came out
 * as an error and the name was put twice. From 5.15 it returns an int and leaves the name to the caller,
 * the same boundary as filename_lookup() in susfs_create_vfs_putname_after_lookup(). */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
#define CREATE_PARENTAT_PUTS_ON_ERROR 1
#else
#define CREATE_PARENTAT_PUTS_ON_ERROR 0
#endif

/* A resolver on the wrong symbol can answer success without filling @parent, and the caller would
 * then use a NULL mount. An empty parent is a failure and the caller keeps the name. */
static __nocfi noinline int create_parentat(int dfd, struct filename *name, struct path *parent,
					    struct qstr *last, int *type)
{
	int err;

	parent->mnt = NULL;
	parent->dentry = NULL;
#if CREATE_PARENTAT_PUTS_ON_ERROR
	{
		struct filename *ret = ((struct filename *(*)(int, struct filename *, unsigned int,
							      struct path *, struct qstr *, int *))
					create_filename_parentat_fn)(dfd, name, 0, parent, last, type);

		if (IS_ERR(ret))
			return PTR_ERR(ret);
		err = 0;
	}
#else
	err = create_filename_parentat_fn(dfd, name, 0, parent, last, type, NULL);
	if (err)
		return err;
#endif
	if (!parent->mnt || !parent->dentry) {
		pr_warn_once("create_gate: filename_parentat answered success without a parent, so the symbol is the wrong one\n");
		return -EOPNOTSUPP;
	}
	return err;
}

int __nocfi noinline susfs_create_vfs_absent_path(int dfd, const char __user *pathname,
						  char *buf, size_t len)
{
	char tmp[256];
	struct filename *name;
	struct path parent;
	struct qstr last;
	int type = 0, err;
	char *dir;

	if (!create_filename_parentat_fn || !create_d_path_fn)
		return -EOPNOTSUPP;

	name = create_getname(pathname);
	if (IS_ERR(name))
		return PTR_ERR(name);

	err = create_parentat(dfd, name, &parent, &last, &type);
	if (err) {
		if (!CREATE_PARENTAT_PUTS_ON_ERROR)
			create_putname(name);
		return err;
	}
	if (type != LAST_NORM) {
		err = -EINVAL;
	} else {
		dir = create_d_path(&parent, tmp, sizeof(tmp));
		err = IS_ERR(dir) ? PTR_ERR(dir) : create_join_path(dir, last.name, last.len, buf, len);
	}
	path_put(&parent);
	/* last.name points into the filename, so it goes after the join. */
	create_putname(name);
	return err;
}
long __nocfi noinline susfs_create_vfs_mkdirat(int dfd, const char __user *pathname,
                                               umode_t mode,
                                               int (*existing)(struct inode *inode))
{
	struct filename *name;
	struct path path;
	struct qstr last;
	int type = 0, err, err2;
	struct dentry *dentry;

	if (!create_takeover_ready)
		return -ENOSYS;

	name = create_getname(pathname);
	if (IS_ERR(name))
		return PTR_ERR(name);

	err = create_parentat(dfd, name, &path, &last, &type);
	if (err) {
		if (!CREATE_PARENTAT_PUTS_ON_ERROR)
			create_putname(name);
		return err;
	}
	if (type != LAST_NORM) {
		path_put(&path);
		create_putname(name);
		return -EEXIST;
	}

	err2 = mnt_want_write(path.mnt);
	inode_lock_nested(d_inode(path.dentry), I_MUTEX_PARENT);
	dentry = create_lookup_one_qstr_excl_fn(&last, path.dentry,
						LOOKUP_CREATE | LOOKUP_EXCL);
	if (IS_ERR(dentry)) {
		err = PTR_ERR(dentry);
		inode_unlock(d_inode(path.dentry));
		if (!err2)
			mnt_drop_write(path.mnt);
		path_put(&path);
		create_putname(name);
		return err;
	}

	if (d_is_positive(dentry)) {
		int answer = existing ? existing(d_inode(dentry)) : -EEXIST;

		dput(dentry);
		inode_unlock(d_inode(path.dentry));
		if (!err2)
			mnt_drop_write(path.mnt);
		path_put(&path);
		create_putname(name);
		return answer;
	}

	if (err2) {
		dput(dentry);
		inode_unlock(d_inode(path.dentry));
		path_put(&path);
		create_putname(name);
		return err2;
	}

	/* Before 6.3 only the caller strips the umask, vfs_mkdir() does not. */
	mode = create_strip_umask(d_inode(path.dentry), mode);
	err = create_security_mkdir(&path, dentry, mode);
	if (!err)
		err = create_vfs_mkdir(&path, dentry, mode);

	create_done_path(&path, dentry);
	create_putname(name);
	return err;
}
