#include <unistd.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nf_conntrack_tcp.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <string.h>
#include <net/if_arp.h>
#include <sys/wait.h>
#include <sched.h>
#include <sys/mount.h>
#include <net/if.h>
#include <linux/sockios.h>
#include <libnl3/netlink/msg.h>
#include <assert.h>
#include <stdint.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <map>
#include <cstring>

#include "common.h"
#include "libnetlink.h"
#include "ct.h"

struct cmp_str
{
	bool operator()(char const *a, char const *b) const
	{
		return std::strcmp(a, b) < 0;
	}
};

static std::map<const char*, uint16_t, cmp_str> constants = {
	{ "CTA_UNSPEC", CTA_UNSPEC },
	{ "CTA_TUPLE_ORIG", CTA_TUPLE_ORIG },
	{ "CTA_TUPLE_REPLY", CTA_TUPLE_REPLY },
	{ "CTA_STATUS", CTA_STATUS },
	{ "CTA_PROTOINFO", CTA_PROTOINFO },
	{ "CTA_HELP", CTA_HELP },
	{ "CTA_NAT_SRC", CTA_NAT_SRC },
	{ "CTA_NAT", CTA_NAT },
	{ "CTA_TIMEOUT", CTA_TIMEOUT },
	{ "CTA_MARK", CTA_MARK },
	{ "CTA_COUNTERS_ORIG", CTA_COUNTERS_ORIG },
	{ "CTA_COUNTERS_REPLY", CTA_COUNTERS_REPLY },
	{ "CTA_USE", CTA_USE },
	{ "CTA_ID", CTA_ID },
	{ "CTA_NAT_DST", CTA_NAT_DST },
	{ "CTA_TUPLE_MASTER", CTA_TUPLE_MASTER },
	{ "CTA_NAT_SEQ_ADJ_ORIG", CTA_NAT_SEQ_ADJ_ORIG },
	{ "CTA_NAT_SEQ_ADJ_REPLY", CTA_NAT_SEQ_ADJ_REPLY },
	{ "CTA_SECMARK", CTA_SECMARK },
	{ "CTA_ZONE", CTA_ZONE },
	{ "CTA_SECCTX", CTA_SECCTX },
	{ "CTA_TIMESTAMP", CTA_TIMESTAMP },
		
#ifndef OLD_IPTABLES
	{ "CTA_MARK_MASK", CTA_MARK_MASK },
#endif

	{ "CTA_MAX", CTA_MAX },
	{ "CTA_TUPLE_UNSPEC", CTA_TUPLE_UNSPEC },
	{ "CTA_TUPLE_IP", CTA_TUPLE_IP },
	{ "CTA_TUPLE_PROTO", CTA_TUPLE_PROTO },
	{ "CTA_TUPLE_MAX", CTA_TUPLE_MAX },
	{ "CTA_IP_UNSPEC", CTA_IP_UNSPEC },
	{ "CTA_IP_V4_SRC", CTA_IP_V4_SRC },
	{ "CTA_IP_V4_DST", CTA_IP_V4_DST },
	{ "CTA_IP_V6_SRC", CTA_IP_V6_SRC },
	{ "CTA_IP_V6_DST", CTA_IP_V6_DST },
	{ "CTA_IP_MAX", CTA_IP_MAX },
	{ "CTA_PROTO_UNSPEC", CTA_PROTO_UNSPEC },
	{ "CTA_PROTO_NUM", CTA_PROTO_NUM },
	{ "CTA_PROTO_SRC_PORT", CTA_PROTO_SRC_PORT },
	{ "CTA_PROTO_DST_PORT", CTA_PROTO_DST_PORT },
	{ "CTA_PROTO_ICMP_ID", CTA_PROTO_ICMP_ID },
	{ "CTA_PROTO_ICMP_TYPE", CTA_PROTO_ICMP_TYPE },
	{ "CTA_PROTO_ICMP_CODE", CTA_PROTO_ICMP_CODE },
	{ "CTA_PROTO_ICMPV6_ID", CTA_PROTO_ICMPV6_ID },
	{ "CTA_PROTO_ICMPV6_TYPE", CTA_PROTO_ICMPV6_TYPE },
	{ "CTA_PROTO_ICMPV6_CODE", CTA_PROTO_ICMPV6_CODE },
	{ "CTA_PROTO_MAX", CTA_PROTO_MAX },
	{ "CTA_PROTOINFO_UNSPEC", CTA_PROTOINFO_UNSPEC },
	{ "CTA_PROTOINFO_TCP", CTA_PROTOINFO_TCP },
	{ "CTA_PROTOINFO_DCCP", CTA_PROTOINFO_DCCP },
	{ "CTA_PROTOINFO_SCTP", CTA_PROTOINFO_SCTP },
	{ "CTA_PROTOINFO_MAX", CTA_PROTOINFO_MAX },
	{ "CTA_PROTOINFO_TCP_UNSPEC", CTA_PROTOINFO_TCP_UNSPEC },
	{ "CTA_PROTOINFO_TCP_STATE", CTA_PROTOINFO_TCP_STATE },
	{ "CTA_PROTOINFO_TCP_WSCALE_ORIGINAL", CTA_PROTOINFO_TCP_WSCALE_ORIGINAL },
	{ "CTA_PROTOINFO_TCP_WSCALE_REPLY", CTA_PROTOINFO_TCP_WSCALE_REPLY },
	{ "CTA_PROTOINFO_TCP_FLAGS_ORIGINAL", CTA_PROTOINFO_TCP_FLAGS_ORIGINAL },
	{ "CTA_PROTOINFO_TCP_FLAGS_REPLY", CTA_PROTOINFO_TCP_FLAGS_REPLY },
	{ "CTA_PROTOINFO_TCP_MAX", CTA_PROTOINFO_TCP_MAX },
	{ "CTA_PROTOINFO_DCCP_UNSPEC", CTA_PROTOINFO_DCCP_UNSPEC },
	{ "CTA_PROTOINFO_DCCP_STATE", CTA_PROTOINFO_DCCP_STATE },
	{ "CTA_PROTOINFO_DCCP_ROLE", CTA_PROTOINFO_DCCP_ROLE },
	{ "CTA_PROTOINFO_DCCP_HANDSHAKE_SEQ", CTA_PROTOINFO_DCCP_HANDSHAKE_SEQ },
	{ "CTA_PROTOINFO_DCCP_MAX", CTA_PROTOINFO_DCCP_MAX },
	{ "CTA_PROTOINFO_SCTP_UNSPEC", CTA_PROTOINFO_SCTP_UNSPEC },
	{ "CTA_PROTOINFO_SCTP_STATE", CTA_PROTOINFO_SCTP_STATE },
	{ "CTA_PROTOINFO_SCTP_VTAG_ORIGINAL", CTA_PROTOINFO_SCTP_VTAG_ORIGINAL },
	{ "CTA_PROTOINFO_SCTP_VTAG_REPLY", CTA_PROTOINFO_SCTP_VTAG_REPLY },
	{ "CTA_PROTOINFO_SCTP_MAX", CTA_PROTOINFO_SCTP_MAX },
	{ "CTA_COUNTERS_UNSPEC", CTA_COUNTERS_UNSPEC },
	{ "CTA_COUNTERS_PACKETS", CTA_COUNTERS_PACKETS },
	{ "CTA_COUNTERS_BYTES", CTA_COUNTERS_BYTES },
	{ "CTA_COUNTERS32_PACKETS", CTA_COUNTERS32_PACKETS },
	{ "CTA_COUNTERS32_BYTES", CTA_COUNTERS32_BYTES },
	{ "CTA_COUNTERS_MAX", CTA_COUNTERS_MAX },
	{ "CTA_TIMESTAMP_UNSPEC", CTA_TIMESTAMP_UNSPEC },
	{ "CTA_TIMESTAMP_START", CTA_TIMESTAMP_START },
	{ "CTA_TIMESTAMP_STOP", CTA_TIMESTAMP_STOP },
	{ "CTA_TIMESTAMP_MAX", CTA_TIMESTAMP_MAX },
	{ "CTA_NAT_UNSPEC", CTA_NAT_UNSPEC },
		
#ifndef OLD_IPTABLES
	{ "CTA_NAT_V4_MINIP", CTA_NAT_V4_MINIP },
	{ "CTA_NAT_MINIP", CTA_NAT_MINIP },
	{ "CTA_NAT_V4_MAXIP", CTA_NAT_V4_MAXIP },
	{ "CTA_NAT_MAXIP", CTA_NAT_MAXIP },
	{ "CTA_NAT_PROTO", CTA_NAT_PROTO },
	{ "CTA_NAT_V6_MINIP", CTA_NAT_V6_MINIP },
	{ "CTA_NAT_V6_MAXIP", CTA_NAT_V6_MAXIP },
#endif

	{ "CTA_NAT_MAX", CTA_NAT_MAX },
	{ "CTA_PROTONAT_UNSPEC", CTA_PROTONAT_UNSPEC },
	{ "CTA_PROTONAT_PORT_MIN", CTA_PROTONAT_PORT_MIN },
	{ "CTA_PROTONAT_PORT_MAX", CTA_PROTONAT_PORT_MAX },
	{ "CTA_PROTONAT_MAX", CTA_PROTONAT_MAX },
	{ "CTA_NAT_SEQ_UNSPEC", CTA_NAT_SEQ_UNSPEC },
	{ "CTA_NAT_SEQ_CORRECTION_POS", CTA_NAT_SEQ_CORRECTION_POS },
	{ "CTA_NAT_SEQ_OFFSET_BEFORE", CTA_NAT_SEQ_OFFSET_BEFORE },
	{ "CTA_NAT_SEQ_OFFSET_AFTER", CTA_NAT_SEQ_OFFSET_AFTER },
	{ "CTA_NAT_SEQ_MAX", CTA_NAT_SEQ_MAX },
	{ "CTA_EXPECT_UNSPEC", CTA_EXPECT_UNSPEC },
	{ "CTA_EXPECT_MASTER", CTA_EXPECT_MASTER },
	{ "CTA_EXPECT_TUPLE", CTA_EXPECT_TUPLE },
	{ "CTA_EXPECT_MASK", CTA_EXPECT_MASK },
	{ "CTA_EXPECT_TIMEOUT", CTA_EXPECT_TIMEOUT },
	{ "CTA_EXPECT_ID", CTA_EXPECT_ID },
	{ "CTA_EXPECT_HELP_NAME", CTA_EXPECT_HELP_NAME },
	{ "CTA_EXPECT_ZONE", CTA_EXPECT_ZONE },
	{ "CTA_EXPECT_FLAGS", CTA_EXPECT_FLAGS },
#ifndef OLD_IPTABLES
	{ "CTA_EXPECT_CLASS", CTA_EXPECT_CLASS },
	{ "CTA_EXPECT_NAT", CTA_EXPECT_NAT },
	{ "CTA_EXPECT_FN", CTA_EXPECT_FN },
	{ "CTA_EXPECT_MAX", CTA_EXPECT_MAX },
	{ "CTA_EXPECT_NAT_UNSPEC", CTA_EXPECT_NAT_UNSPEC },
	{ "CTA_EXPECT_NAT_DIR", CTA_EXPECT_NAT_DIR },
	{ "CTA_EXPECT_NAT_TUPLE", CTA_EXPECT_NAT_TUPLE },
	{ "CTA_EXPECT_NAT_MAX", CTA_EXPECT_NAT_MAX },
#endif

	{ "CTA_HELP_UNSPEC", CTA_HELP_UNSPEC },
	{ "CTA_HELP_NAME", CTA_HELP_NAME },
		
#ifndef OLD_IPTABLES
	{ "CTA_HELP_INFO", CTA_HELP_INFO },
#endif
	{ "CTA_HELP_MAX", CTA_HELP_MAX },
	{ "CTA_SECCTX_UNSPEC", CTA_SECCTX_UNSPEC },
	{ "CTA_SECCTX_NAME", CTA_SECCTX_NAME },
	{ "CTA_SECCTX_MAX", CTA_SECCTX_MAX },
		
#ifndef OLD_IPTABLES
	{ "CTA_STATS_UNSPEC", CTA_STATS_UNSPEC },
	{ "CTA_STATS_SEARCHED", CTA_STATS_SEARCHED },
	{ "CTA_STATS_FOUND", CTA_STATS_FOUND },
	{ "CTA_STATS_NEW", CTA_STATS_NEW },
	{ "CTA_STATS_INVALID", CTA_STATS_INVALID },
	{ "CTA_STATS_IGNORE", CTA_STATS_IGNORE },
	{ "CTA_STATS_DELETE", CTA_STATS_DELETE },
	{ "CTA_STATS_DELETE_LIST", CTA_STATS_DELETE_LIST },
	{ "CTA_STATS_INSERT", CTA_STATS_INSERT },
	{ "CTA_STATS_INSERT_FAILED", CTA_STATS_INSERT_FAILED },
	{ "CTA_STATS_DROP", CTA_STATS_DROP },
	{ "CTA_STATS_EARLY_DROP", CTA_STATS_EARLY_DROP },
	{ "CTA_STATS_ERROR", CTA_STATS_ERROR },
	{ "CTA_STATS_SEARCH_RESTART", CTA_STATS_SEARCH_RESTART },
	{ "CTA_STATS_MAX", CTA_STATS_MAX },
	{ "CTA_STATS_GLOBAL_UNSPEC", CTA_STATS_GLOBAL_UNSPEC },
	{ "CTA_STATS_GLOBAL_ENTRIES", CTA_STATS_GLOBAL_ENTRIES },
	{ "CTA_STATS_GLOBAL_MAX", CTA_STATS_GLOBAL_MAX },
	{ "CTA_STATS_EXP_UNSPEC", CTA_STATS_EXP_UNSPEC },
	{ "CTA_STATS_EXP_NEW", CTA_STATS_EXP_NEW },
	{ "CTA_STATS_EXP_CREATE", CTA_STATS_EXP_CREATE },
	{ "CTA_STATS_EXP_DELETE", CTA_STATS_EXP_DELETE },
	{ "CTA_STATS_EXP_MAX", CTA_STATS_EXP_MAX }
#endif
};

static cr_filter* filter = NULL;
static int filter_len;
static int filter_af = 0;
static bool filter_valid = true;
static uint32_t restore_mark = 0, restore_mark_mask = -1;

void restore_mark_init(uint32_t mark, uint32_t mark_mask) {
	restore_mark = htonl(mark);
	restore_mark_mask = ~htonl(mark_mask);
}
void restore_mark_free() {
	restore_mark_init(0, 0);
}

int cr_constant(const char* key)
{
	auto it = constants.find(key);
	if (it == constants.end())
	{
		return -1;
	}
	return it->second;
}

void conditional_free()
{
	filter_af = 0;
	filter_valid = true;
	
	//nothing to with the filter
	if (filter == NULL) return;
	
	for (int i = 0; i < filter_len; i++)
	{
		if (filter[i].max != 0)
		{
			free(filter[i].internal);
		}
	}
	free(filter);
	
	filter = NULL;
	filter_len = 0;
}
void conditional_init(int address_family, cr_filter* filters, int filters_len)
{
    conditional_free();
    filter_af = address_family;
    if (filters_len == 0) return;
    if (filters_len < 0 || filters == NULL || (size_t)filters_len > SIZE_MAX / sizeof(cr_filter)) {
        filter_valid = false;
        return;
    }
    filter = (cr_filter*)calloc(filters_len, sizeof(cr_filter));
    if (filter == NULL) { filter_valid = false; return; }
    filter_len = filters_len;
    for (int i = 0; i < filter_len; i++) {
        filter[i] = filters[i];
        if (filter[i].max != 0) {
            filter[i].internal = calloc((size_t)filter[i].max + 1, sizeof(nlattr*));
            if (filter[i].internal == NULL) {
                // Later entries remain zeroed so cleanup never frees caller pointers.
                conditional_free();
                filter_valid = false;
                return;
            }
        }
    }
}

/* Match a locally supplied netlink record against the configured attribute path. */
bool conditional_filter(struct nlmsghdr *nlh)
{
    if (!filter_valid || nlh == NULL || nlh->nlmsg_len < NLMSG_LENGTH(sizeof(nfgenmsg))) return false;
    const auto* msg = (nfgenmsg*)NLMSG_DATA(nlh);
    if (filter_af != 0 && msg->nfgen_family != filter_af) return false;
    struct nlattr *tb[CTA_MAX + 1] = {};
    if (nlmsg_parse(nlh, sizeof(nfgenmsg), tb, CTA_MAX, NULL) < 0) return false;
    if (filter == NULL) return true;
    auto** current = tb;
    int maximum = CTA_MAX;
    for (int i = 0; i < filter_len; i++) {
        auto* f = &filter[i];
        if (f->key == CTA_UNSPEC) {
            if (i == 0 || f->max != 0 || f->compare_len != 0) return false;
            current = tb;
            maximum = CTA_MAX;
            continue;
        }
        if (f->key < 0 || f->key > maximum || current[f->key] == NULL) return false;
        auto* attribute = current[f->key];
        if (f->max != 0) {
            auto** nested = (nlattr**)f->internal;
            if (nested == NULL) return false;
            memset(nested, 0, ((size_t)f->max + 1) * sizeof(nlattr*));
            if (nla_parse_nested(nested, f->max, attribute, NULL) < 0) return false;
            current = nested;
            maximum = f->max;
        } else if (f->compare_len != 0) {
            if (f->compare == NULL || nla_len(attribute) < f->compare_len ||
                memcmp(nla_data(attribute), f->compare, f->compare_len) != 0) return false;
        }
    }
    return true;
}

/*
Extract a field
*/
bool cr_extract_field(cr_filter* filters, int filters_len, struct nlmsghdr *nlh, void* output, int output_len)
{
    if (filters == NULL || filters_len <= 0 || output == NULL || output_len <= 0 || nlh == NULL ||
        nlh->nlmsg_len < NLMSG_LENGTH(sizeof(nfgenmsg))) return false;
    struct nlattr *tb[CTA_MAX + 1] = {};
    if (nlmsg_parse(nlh, sizeof(nfgenmsg), tb, CTA_MAX, NULL) < 0) return false;
    auto** current = tb;
    int maximum = CTA_MAX;
    auto fail = [&]() { if (current != tb) free(current); return false; };
    for (int i = 0; i < filters_len; i++) {
        auto* f = &filters[i];
        if (f->key < 0 || f->key > maximum || current[f->key] == NULL) return fail();
        auto* attribute = current[f->key];
        if (f->max != 0) {
            if (i + 1 == filters_len) return fail();
            auto** nested = (nlattr**)calloc((size_t)f->max + 1, sizeof(nlattr*));
            if (nested == NULL) return fail();
            if (nla_parse_nested(nested, f->max, attribute, NULL) < 0) {
                free(nested);
                return fail();
            }
            if (current != tb) free(current);
            current = nested;
            maximum = f->max;
        } else {
            if (nla_len(attribute) < output_len) return fail();
            memcpy(output, nla_data(attribute), output_len);
            if (current != tb) free(current);
            return true;
        }
    }
    return fail();
}

static int dump_one_nf(struct nlmsghdr *hdr, void *arg)
{
	struct cr_img *img = (cr_img *)arg;
	
	if (!conditional_filter(hdr))
	{
		return 0;
	}

	if ((size_t)hdr->nlmsg_len > SIZE_MAX - sizeof(cr_node*)) return -ENOMEM;
	cr_node* node = (cr_node*)malloc(sizeof(cr_node*) + hdr->nlmsg_len);
	if (node == NULL) return -ENOMEM;
	memcpy(node->data, hdr, hdr->nlmsg_len);
	
	node->next = img->start;
	img->start = node;
		
	return 0;
}

static int ct_restore_callback(struct nlmsghdr *nlh, size_t capacity)
{
	struct nfgenmsg *msg;
	struct nlattr *tb[CTA_MAX + 1] = {}, *tbp[CTA_PROTOINFO_MAX + 1] = {}, *tb_tcp[CTA_PROTOINFO_TCP_MAX + 1] = {};
	int err;

	if (nlh == NULL || nlh->nlmsg_len < NLMSG_LENGTH(sizeof(nfgenmsg))) return -EINVAL;
	msg = (nfgenmsg *)NLMSG_DATA(nlh);

	if (msg->nfgen_family != AF_INET && msg->nfgen_family != AF_INET6)
		return 0;

	err = nlmsg_parse(nlh, sizeof(struct nfgenmsg), tb, CTA_MAX, NULL);
	if (err < 0)
		return -1;
	
    if (restore_mark != 0 || restore_mark_mask != (uint32_t)-1) {
        uint32_t mark = 0;
        if (tb[CTA_MARK] != NULL) {
            if (nla_len(tb[CTA_MARK]) < (int)sizeof(mark)) return -EINVAL;
            memcpy(&mark, nla_data(tb[CTA_MARK]), sizeof(mark));
        } else {
            const size_t offset = NLMSG_ALIGN(nlh->nlmsg_len);
            const size_t length = offset + NLA_ALIGN(NLA_HDRLEN + sizeof(mark));
            if (length > capacity || length > UINT32_MAX) return -EINVAL;
            memset((char*)nlh + nlh->nlmsg_len, 0, length - nlh->nlmsg_len);
            tb[CTA_MARK] = (nlattr*)((char*)nlh + offset);
            tb[CTA_MARK]->nla_type = CTA_MARK;
            tb[CTA_MARK]->nla_len = NLA_HDRLEN + sizeof(mark);
            nlh->nlmsg_len = length;
        }
        mark = (mark & restore_mark_mask) ^ restore_mark;
        memcpy(nla_data(tb[CTA_MARK]), &mark, sizeof(mark));
    }

	if (!tb[CTA_PROTOINFO])
		return 0;

	err = nla_parse_nested(tbp, CTA_PROTOINFO_MAX, tb[CTA_PROTOINFO], NULL);
	if (err < 0)
		return -1;

	if (!tbp[CTA_PROTOINFO_TCP])
		return 0;

	err = nla_parse_nested(tb_tcp, CTA_PROTOINFO_TCP_MAX, tbp[CTA_PROTOINFO_TCP], NULL);
	if (err < 0)
		return -1;

	if (tb_tcp[CTA_PROTOINFO_TCP_FLAGS_ORIGINAL]) {
		struct nf_ct_tcp_flags *flags;

		if (nla_len(tb_tcp[CTA_PROTOINFO_TCP_FLAGS_ORIGINAL]) < (int)sizeof(*flags)) return -EINVAL;
		flags = (nf_ct_tcp_flags *)nla_data(tb_tcp[CTA_PROTOINFO_TCP_FLAGS_ORIGINAL]);
		flags->flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
		flags->mask |= IP_CT_TCP_FLAG_BE_LIBERAL;
	}

	if (tb_tcp[CTA_PROTOINFO_TCP_FLAGS_REPLY]) {
		struct nf_ct_tcp_flags *flags;

		if (nla_len(tb_tcp[CTA_PROTOINFO_TCP_FLAGS_REPLY]) < (int)sizeof(*flags)) return -EINVAL;
		flags = (nf_ct_tcp_flags *)nla_data(tb_tcp[CTA_PROTOINFO_TCP_FLAGS_REPLY]);
		flags->flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
		flags->mask |= IP_CT_TCP_FLAG_BE_LIBERAL;
	}

	return 0;
}

/*
Restore from buffer
*/
int restore_nf_cts(bool expectation, char* data, int data_len)
{
	struct nlmsghdr header = {};
	struct nlmsghdr *record = NULL;
	int exit_code = -1, sk;
	int i = 0;
	int counter = 0;
	int res;

	if (data_len < 0 || (data_len > 0 && data == NULL)) return -EINVAL;
	sk = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
	if (sk < 0) {
		exit_code = -errno;
		pr_perror("Can't open rtnl sock for net dump");
		goto out_img;
	}

	while (i < data_len) {
		if ((size_t)(data_len - i) < sizeof(header))
		{
			break;
		}

		// Packed input records need not begin at an aligned address.
		memcpy(&header, &data[i], sizeof(header));
		const int offset = i;
		
		if (header.nlmsg_len < NLMSG_LENGTH(sizeof(nfgenmsg))) { exit_code = -EINVAL; goto out; }
		if (header.nlmsg_len > (unsigned)(data_len - i))
		{
			break;
		}
		i += header.nlmsg_len;
		
        // Reserve space for an optional absent mark without modifying the caller's record buffer.
        const size_t capacity = NLMSG_ALIGN((size_t)header.nlmsg_len) + NLA_ALIGN(NLA_HDRLEN + sizeof(uint32_t));
        record = (nlmsghdr*)malloc(capacity);
        if (record == NULL) { exit_code = -ENOMEM; goto out; }
        memcpy(record, &data[offset], header.nlmsg_len);
        if (!expectation && ct_restore_callback(record, capacity)) {
            pr_info("Unable to adjust CT for restore\n");
            exit_code = -EINVAL;
            goto out;
        }
        record->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
        res = do_rtnl_req(sk, record, record->nlmsg_len, NULL, NULL, NULL);
        free(record);
        record = NULL;
		if (res) {
			pr_perror("Unable to insert CT");
			exit_code = res;
			goto out;
		}
		
		counter++;
		assert(i <= data_len);
	}
	
	if (i == data_len) {
		exit_code = 0;
	}
	else {
		exit_code = data_len - i;
		pr_info("%d data is remaining\n", exit_code);
	}
	
	pr_info("%d successfully restored\n", counter);
out:
	free(record);
	close(sk);
out_img:
	return exit_code;
}

/**
Dump connections
*/
int dump_nf_cts(bool expectations, struct cr_img* out)
{
	struct cr_img img = { 0 };
	struct {
		struct nlmsghdr nlh;
		struct nfgenmsg g;
	} req;
	int sk = -1, ret;

	pr_info("Dumping netns links (table: %s)\n", expectations ? "expect" : "default");

	ret = sk = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
	if (sk < 0) {
		ret = -errno;
		pr_perror("Can't open rtnl sock for net dump");
		*out = { 0 };
		goto out;
	}

	memset(&req, 0, sizeof(req));
	req.nlh.nlmsg_len = sizeof(req);
	req.nlh.nlmsg_type = ((expectations ? NFNL_SUBSYS_CTNETLINK_EXP : NFNL_SUBSYS_CTNETLINK) << 8);

	if (!expectations)
		req.nlh.nlmsg_type |= IPCTNL_MSG_CT_GET;
	else
		req.nlh.nlmsg_type |= IPCTNL_MSG_EXP_GET;

	req.nlh.nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST;
	req.nlh.nlmsg_pid = 0;
	req.nlh.nlmsg_seq = CR_NLMSG_SEQ;
	req.g.nfgen_family = AF_UNSPEC;

	ret = do_rtnl_req(sk, &req, sizeof(req), dump_one_nf, NULL, &img);
	
	*out = img;
out:
	if (sk >= 0)
	{
		close(sk);
	}
	
	return ret;

}

/**
Free all memory in the crimg linked list
*/
void cr_free(cr_img* img)
{
	if (img == NULL) return;
	struct cr_node* node = img->start;
	img->start = NULL;
	while (node != NULL)
	{
		struct cr_node* temp = node->next;
		free(node);
		node = temp;
	}
}

int cr_length(cr_node* node)
{
	struct nlmsghdr *hdr = (struct nlmsghdr *)node->data;	
	return hdr->nlmsg_len + sizeof(cr_node*);
}

void cr_output(struct cr_node* node)
{
	struct nlmsghdr *hdr = (struct nlmsghdr *)node->data;	
	unsigned char* msg = (unsigned char*)hdr;
	
	for (int i = 0; i < hdr->nlmsg_len; i++) {
		printf("%02x", msg[i]);
	}
	puts("");
}
