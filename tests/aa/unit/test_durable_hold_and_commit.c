/* Unit test for outbound durable hold queue and aaOnDurableCommit gating. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "server.h"
#include "aa.h"
#include "crc64.h"

int main(void) {
    crc64_init();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = 1;
    server.aa_max_outbound_hold_bytes = 65536;
    server.aa_max_total_backlog_bytes = 1024 * 1024;
    server.aa_origin_backlog_size = 65536;
    server.aof_state = AOF_OFF;
    server.aa_sim_fsync_hold = 1;
    memcpy(server.replid, "1111111111111111111111111111111111111111", AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';

    aaInitServer();
    assert(aaShardIdFromStr("11111111-1111-4111-8111-111111111111", 36, &server.aa_shard_id) == C_OK);

    robj *cmd = createStringObject("SET", 3);
    robj *k = createStringObject("hold:k1", 7);
    robj *v = createStringObject("val1", 4);
    robj *argv[3] = {cmd, k, v};
    uint64_t hlc = 1000;
    assert(aaEmitFrame(AA_OP_LWW_BLIND, 0, 0, hlc, 1, &server.aa_shard_id, 0, 0, 0, argv, 3) == C_OK);
    assert(server.aa_outbound_hold_bytes > 0);
    assert(listLength(server.aa_outbound_hold_list) == 1);
    assert(server.aa_aof_batch_seq_next == 1);
    assert(server.aa_durable_hlc_watermark == 0);

    aaOriginOffset *vr = aaFindVRepl(&server.aa_shard_id);
    assert(vr != NULL);
    assert(vr->offset > 0);
    assert(vr->durable_offset == 0);

    /* Commit ignored while aa_sim_fsync_hold is enabled. */
    aaOnDurableCommit(1, 0);
    assert(server.aa_outbound_hold_bytes > 0);
    assert(vr->durable_offset == 0);

    /* Commit ignored on partial write error even after hold lifts. */
    server.aa_sim_fsync_hold = 0;
    aaOnDurableCommit(1, 1);
    assert(server.aa_outbound_hold_bytes > 0);
    assert(vr->durable_offset == 0);

    /* Clean durable commit drains queue and advances watermarks. */
    aaOnDurableCommit(1, 0);
    assert(server.aa_outbound_hold_bytes == 0);
    assert(listLength(server.aa_outbound_hold_list) == 0);
    assert(vr->durable_offset == vr->offset);
    assert(server.aa_durable_hlc_watermark == hlc);
    assert(server.aa_aof_batch_seq_committed == 1);

    decrRefCount(cmd);
    decrRefCount(k);
    decrRefCount(v);
    aaFreeServerState();
    printf("PASS test_durable_hold_and_commit (1/1)\n");
    return 0;
}
