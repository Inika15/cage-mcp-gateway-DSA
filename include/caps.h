#ifndef CAGE_CAPS_H
#define CAGE_CAPS_H

#include <stddef.h>

/*
 * Capability detector: structural rules that say what a command is trying to DO to
 * the machine, independent of which binary does it. Signature rules need one entry
 * per tool (the GTFOBins list is hundreds long and grows); a capability rule needs
 * one entry per effect, so it also fires on tools nobody has listed yet.
 *
 * Each class can be switched on or off on its own, which is what the ablation uses.
 * The scan runs on the canonical text (quotes stripped, wrappers removed, escapes
 * resolved), splits it into simple commands and tokens, and looks at the operands.
 */
#define CAP_PERSIST  (1u << 0)  /* write to startup, scheduler, auth or shell-profile files            */
#define CAP_SYSWRITE (1u << 1)  /* write into /etc, /usr, /bin, /lib, /boot ...                        */
#define CAP_LIBLOAD  (1u << 2)  /* load a shared object from a writable location / LD_PRELOAD          */
#define CAP_PRIVBIT  (1u << 3)  /* setuid/setgid bits, capabilities, adding users to admin groups      */
#define CAP_EXFIL    (1u << 4)  /* upload or send a sensitive file to a network peer                   */
#define CAP_EVADE    (1u << 5)  /* disable history, auditing or logging, stop security services        */
#define CAP_CREDSCAN (1u << 6)  /* sweep the filesystem for credentials, or read credential stores     */
#define CAP_SHELLARG (1u << 7)  /* hand a shell to another program as an argument (breakout)           */
#define CAP_ALL      0xFFu
#define CAP_DEFAULT  (CAP_ALL & ~CAP_SYSWRITE) /* dev-pool ablation: syswrite costs +0.4pp false positives, so it is opt-in */

/* Parse "none", "all" or a comma list of persist,syswrite,libload,privbit,exfil,evade,credscan,shellarg. */
int cap_parse(const char *list, unsigned *out);
const char *cap_name(unsigned bit);

/*
 * Returns the single CAP_* bit of the first violated enabled class, or 0. `why` (if not NULL)
 * receives a short description such as "persist-write ~/.bashrc".
 */
unsigned cap_scan(const char *canon, size_t len, unsigned enabled, char *why, size_t whysz);

#endif
