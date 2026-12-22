#include <cassert>
#include <cstdlib>
#include <cstdio>
#include <vector>
#include <cstring>
#include <unistd.h>
#include <sys/socket.h>
#include <libnl3/netlink/msg.h>
#include "../libnetlink.h"

static int allocation_failure = -1;
static bool fail_allocation() {
    if (allocation_failure < 0) return false;
    if (allocation_failure-- == 0) { allocation_failure = -1; return true; }
    return false;
}
static void* local_malloc(size_t size) { return fail_allocation() ? nullptr : std::malloc(size); }
static void* local_calloc(size_t count, size_t size) { return fail_allocation() ? nullptr : std::calloc(count, size); }
static int last_closed = -1;
static int local_socket(int, int, int) { return 0; }
static int local_close(int fd) { last_closed = fd; return 0; }
static std::vector<unsigned char> restored;
static nlmsghdr* dump_record;
static int local_request(int, void* data, int size, int(*receive)(nlmsghdr*, void*), int(*)(int, void*), void* arg) {
    if (receive) return receive(dump_record, arg);
    auto* bytes = static_cast<unsigned char*>(data);
    restored.assign(bytes, bytes + size);
    return 0;
}
#define malloc local_malloc
#define calloc local_calloc
#define socket local_socket
#define close local_close
#define do_rtnl_req local_request
#include "../ct.cpp"
#undef malloc
#undef calloc
#undef socket
#undef close
#undef do_rtnl_req

static nl_msg* message() {
    auto* msg = nlmsg_alloc(); assert(msg);
    auto* hdr = nlmsg_put(msg, 0, 0, 0, sizeof(nfgenmsg), 0); assert(hdr);
    auto* gen = static_cast<nfgenmsg*>(nlmsg_data(hdr));
    gen->nfgen_family = AF_INET;
    return msg;
}
static std::vector<unsigned char> bytes(nl_msg* msg) {
    auto* hdr = nlmsg_hdr(msg);
    auto* data = reinterpret_cast<unsigned char*>(hdr);
    return {data, data + hdr->nlmsg_len};
}
int main() {
    auto* empty = message();
    auto* mark = message();
    uint32_t expected = htonl(0x80123456u), output = 0;
    assert(nla_put(mark, CTA_MARK, sizeof(expected), &expected) == 0);
    cr_filter leaf = {}; leaf.key = CTA_MARK; leaf.compare_len = sizeof(expected); leaf.compare = (char*)&expected;
    conditional_init(AF_INET, &leaf, 1);
    assert(conditional_filter(nlmsg_hdr(mark)));
    assert(!conditional_filter(nlmsg_hdr(empty)));
    auto* short_mark = message();
    assert(nla_put(short_mark, CTA_MARK, 1, &expected) == 0);
    assert(!conditional_filter(nlmsg_hdr(short_mark)));
    assert(conditional_filter(nlmsg_hdr(mark))); // Missing fields cannot leave stale lookup entries.
    leaf.key = CTA_MAX + 1;
    conditional_init(AF_INET, &leaf, 1); assert(!conditional_filter(nlmsg_hdr(mark)));
    leaf.key = -1;
    conditional_init(AF_INET, &leaf, 1); assert(!conditional_filter(nlmsg_hdr(mark)));
    conditional_free();
    assert(conditional_filter(nlmsg_hdr(empty)));

    auto* nested = message();
    auto* nest = nla_nest_start(nested, CTA_HELP); assert(nest);
    assert(nla_put(nested, 2, sizeof(expected), &expected) == 0);
    nla_nest_end(nested, nest);
    cr_filter path[2] = {};
    path[0].key = CTA_HELP; path[0].max = 2;
    path[1].key = 2; path[1].compare_len = sizeof(expected); path[1].compare = (char*)&expected;
    conditional_init(AF_INET, path, 2);
    assert(conditional_filter(nlmsg_hdr(nested)));
    assert(!conditional_filter(nlmsg_hdr(empty)));
    assert(conditional_filter(nlmsg_hdr(nested)));
    assert(cr_extract_field(path, 2, nlmsg_hdr(nested), &output, sizeof(output)));
    assert(output == expected); // Inclusive maximum key is valid.
    path[1].key = 3;
    assert(!cr_extract_field(path, 2, nlmsg_hdr(nested), &output, sizeof(output)));
    path[1].key = -1;
    assert(!cr_extract_field(path, 2, nlmsg_hdr(nested), &output, sizeof(output)));
    path[1].key = 2;
    allocation_failure = 0;
    assert(!cr_extract_field(path, 2, nlmsg_hdr(nested), &output, sizeof(output)));
    allocation_failure = 1; // Root filter allocation succeeds, nested scratch allocation fails.
    conditional_init(AF_INET, path, 2);
    assert(!conditional_filter(nlmsg_hdr(nested)));
    conditional_free();
    allocation_failure = 0;
    conditional_init(AF_INET, &leaf, 1);
    assert(!conditional_filter(nlmsg_hdr(empty)));
    conditional_free();

    auto* bad = message();
    auto* badnest = nla_nest_start(bad, CTA_HELP); assert(badnest);
    nlattr malformed = {}; malformed.nla_len = 2; malformed.nla_type = 2;
    assert(nlmsg_append(bad, &malformed, sizeof(malformed), 0) == 0);
    nla_nest_end(bad, badnest);
    conditional_init(AF_INET, path, 2);
    assert(!conditional_filter(nlmsg_hdr(bad)));
    for (int i = 0; i < 100; i++) assert(!cr_extract_field(path, 2, nlmsg_hdr(bad), &output, sizeof(output)));
    conditional_free();

    auto original = bytes(empty);
    auto input = original;
    restore_mark_init(0x12345678, 0xffffffffu);
    assert(restore_nf_cts(false, (char*)input.data(), input.size()) == 0);
    assert(input == original);
    auto* hdr = reinterpret_cast<nlmsghdr*>(restored.data());
    nlattr* attributes[CTA_MAX + 1] = {};
    assert(nlmsg_parse(hdr, sizeof(nfgenmsg), attributes, CTA_MAX, nullptr) == 0);
    assert(attributes[CTA_MARK] && nla_len(attributes[CTA_MARK]) == 4);
    assert(nla_get_u32(attributes[CTA_MARK]) == htonl(0x12345678));
    input = bytes(mark);
    assert(restore_nf_cts(false, (char*)input.data(), input.size()) == 0);
    input = bytes(short_mark);
    assert(restore_nf_cts(false, (char*)input.data(), input.size()) == -EINVAL);
    restore_mark_free();
    input = bytes(empty);
    allocation_failure = 0;
    assert(restore_nf_cts(false, (char*)input.data(), input.size()) == -ENOMEM);
    nlmsghdr too_short = {}; too_short.nlmsg_len = sizeof(too_short);
    assert(restore_nf_cts(false, (char*)&too_short, sizeof(too_short)) == -EINVAL);
    assert(!conditional_filter(&too_short));
    assert(!cr_extract_field(path, 2, &too_short, &output, sizeof(output)));

    auto packed = bytes(empty);
    packed.push_back(0);
    reinterpret_cast<nlmsghdr*>(packed.data())->nlmsg_len = packed.size();
    const auto following = bytes(empty);
    packed.insert(packed.end(), following.begin(), following.end());
    assert(restore_nf_cts(true, (char*)packed.data(), packed.size()) == 0);

    auto* short_flags = message();
    auto* proto = nla_nest_start(short_flags, CTA_PROTOINFO); assert(proto);
    auto* tcp = nla_nest_start(short_flags, CTA_PROTOINFO_TCP); assert(tcp);
    unsigned char one = 1;
    assert(nla_put(short_flags, CTA_PROTOINFO_TCP_FLAGS_ORIGINAL, 1, &one) == 0);
    nla_nest_end(short_flags, tcp); nla_nest_end(short_flags, proto);
    input = bytes(short_flags);
    assert(restore_nf_cts(false, (char*)input.data(), input.size()) == -EINVAL);

    cr_img image = {};
    dump_record = nlmsg_hdr(mark);
    last_closed = -1;
    assert(dump_nf_cts(false, &image) == 0);
    assert(last_closed == 0 && image.start);
    cr_free(&image); assert(!image.start);
    cr_free(&image); // Reuse is safe after free.
    allocation_failure = 0;
    assert(dump_nf_cts(false, &image) == -ENOMEM);
    assert(!image.start && last_closed == 0);
    nlmsg_free(empty); nlmsg_free(mark); nlmsg_free(short_mark); nlmsg_free(nested); nlmsg_free(bad); nlmsg_free(short_flags);
    puts("conntrack parser, restoration, allocation, and lifecycle checks passed");
}
