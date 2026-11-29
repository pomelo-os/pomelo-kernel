/* SPDX-License-Identifier: GPL-2.0 */
/* Declarations shared by the kernel-side service files (compiled against the Linux headers). */
#ifndef KSVC_H
#define KSVC_H
struct task_struct *ksvc_new_task(void);
void *ksvc_new_task_co(void *r);
void ksvc_wq_init(void);
extern int ksvc_loglevel;
#endif
