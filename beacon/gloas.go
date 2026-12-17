package beacon

import (
	"github.com/Layr-Labs/eigenpod-proofs-generation/common"
	"github.com/attestantio/go-eth2-client/spec"
	"github.com/attestantio/go-eth2-client/spec/altair"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/pk910/dynamic-ssz/hasher"
	"github.com/pk910/dynamic-ssz/sszutils"
)

func ComputeBeaconStateTopLevelRootsGloas(b *gloas.BeaconState) (*VersionedBeaconStateTopLevelRoots, error) {
	var err error
	beaconStateTopLevelRoots := &BeaconStateTopLevelRootsGloas{}

	hh := hasher.NewHasher()

	// Field (0) 'GenesisTime'
	hh.PutUint64(b.GenesisTime)
	tmp0 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.GenesisTimeRoot = &tmp0
	hh.Reset()

	// Field (1) 'GenesisValidatorsRoot'
	hh.PutBytes(b.GenesisValidatorsRoot[:])
	tmp1 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.GenesisValidatorsRoot = &tmp1
	hh.Reset()

	// Field (2) 'Slot'
	hh.PutUint64(uint64(b.Slot))
	tmp2 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.SlotRoot = &tmp2
	hh.Reset()

	// Field (3) 'Fork'
	if b.Fork == nil {
		b.Fork = new(phase0.Fork)
	}
	if err = b.Fork.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp3 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.ForkRoot = &tmp3
	hh.Reset()

	// Field (4) 'LatestBlockHeader'
	if b.LatestBlockHeader == nil {
		b.LatestBlockHeader = new(phase0.BeaconBlockHeader)
	}
	if err = b.LatestBlockHeader.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp4 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.LatestBlockHeaderRoot = &tmp4
	hh.Reset()

	// Field (5) 'BlockRoots'
	{
		subIndx := hh.Index()
		for _, i := range b.BlockRoots {
			hh.Append(i[:])
		}
		hh.Merkleize(subIndx)
		tmp5 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.BlockRootsRoot = &tmp5
		hh.Reset()
	}

	// Field (6) 'StateRoots'
	{
		subIndx := hh.Index()
		for _, i := range b.StateRoots {
			hh.Append(i[:])
		}
		hh.Merkleize(subIndx)
		tmp6 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.StateRootsRoot = &tmp6
		hh.Reset()
	}

	// Field (7) 'HistoricalRoots'
	{
		subIndx := hh.Index()
		for _, i := range b.HistoricalRoots {
			hh.Append(i[:])
		}
		numItems := uint64(len(b.HistoricalRoots))
		hh.MerkleizeWithMixin(subIndx, numItems, sszutils.CalculateLimit(16777216, numItems, 32))
		tmp7 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.HistoricalRootsRoot = &tmp7
		hh.Reset()
	}

	// Field (8) 'ETH1Data'
	if b.ETH1Data == nil {
		b.ETH1Data = new(phase0.ETH1Data)
	}
	if err = b.ETH1Data.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp8 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.ETH1DataRoot = &tmp8
	hh.Reset()

	// Field (9) 'ETH1DataVotes'
	{
		subIndx := hh.Index()
		num := uint64(len(b.ETH1DataVotes))
		for _, elem := range b.ETH1DataVotes {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 2048)
		tmp9 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.ETH1DataVotesRoot = &tmp9
		hh.Reset()
	}

	// Field (10) 'ETH1DepositIndex'
	hh.PutUint64(b.ETH1DepositIndex)
	tmp10 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.ETH1DepositIndexRoot = &tmp10
	hh.Reset()

	// Field (11) 'Validators'
	{
		subIndx := hh.Index()
		num := uint64(len(b.Validators))
		for _, elem := range b.Validators {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 1099511627776)
		tmp11 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.ValidatorsRoot = &tmp11
		hh.Reset()
	}

	// Field (12) 'Balances'
	{
		subIndx := hh.Index()
		for _, i := range b.Balances {
			hh.AppendUint64(uint64(i))
		}
		hh.FillUpTo32()
		numItems := uint64(len(b.Balances))
		hh.MerkleizeWithMixin(subIndx, numItems, sszutils.CalculateLimit(1099511627776, numItems, 8))
		tmp12 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.BalancesRoot = &tmp12
		hh.Reset()
	}

	// Field (13) 'RANDAOMixes'
	{
		subIndx := hh.Index()
		for _, i := range b.RANDAOMixes {
			hh.Append(i[:])
		}
		hh.Merkleize(subIndx)
		tmp13 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.RANDAOMixesRoot = &tmp13
		hh.Reset()
	}

	// Field (14) 'Slashings'
	{
		subIndx := hh.Index()
		for _, i := range b.Slashings {
			hh.AppendUint64(uint64(i))
		}
		hh.Merkleize(subIndx)
		tmp14 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.SlashingsRoot = &tmp14
		hh.Reset()
	}

	// Field (15) 'PreviousEpochParticipation'
	{
		subIndx := hh.Index()
		for _, i := range b.PreviousEpochParticipation {
			hh.AppendUint8(uint8(i))
		}
		hh.FillUpTo32()
		numItems := uint64(len(b.PreviousEpochParticipation))
		hh.MerkleizeWithMixin(subIndx, numItems, sszutils.CalculateLimit(1099511627776, numItems, 1))
		tmp15 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.PreviousEpochParticipationRoot = &tmp15
		hh.Reset()
	}

	// Field (16) 'CurrentEpochParticipation'
	{
		subIndx := hh.Index()
		for _, i := range b.CurrentEpochParticipation {
			hh.AppendUint8(uint8(i))
		}
		hh.FillUpTo32()
		numItems := uint64(len(b.CurrentEpochParticipation))
		hh.MerkleizeWithMixin(subIndx, numItems, sszutils.CalculateLimit(1099511627776, numItems, 1))
		tmp16 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.CurrentEpochParticipationRoot = &tmp16
		hh.Reset()
	}

	// Field (17) 'JustificationBits'
	hh.PutBytes(b.JustificationBits)
	tmp17 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.JustificationBitsRoot = &tmp17
	hh.Reset()

	// Field (18) 'PreviousJustifiedCheckpoint'
	if b.PreviousJustifiedCheckpoint == nil {
		b.PreviousJustifiedCheckpoint = new(phase0.Checkpoint)
	}
	if err = b.PreviousJustifiedCheckpoint.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp18 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.PreviousJustifiedCheckpointRoot = &tmp18
	hh.Reset()

	// Field (19) 'CurrentJustifiedCheckpoint'
	if b.CurrentJustifiedCheckpoint == nil {
		b.CurrentJustifiedCheckpoint = new(phase0.Checkpoint)
	}
	if err = b.CurrentJustifiedCheckpoint.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp19 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.CurrentJustifiedCheckpointRoot = &tmp19
	hh.Reset()

	// Field (20) 'FinalizedCheckpoint'
	if b.FinalizedCheckpoint == nil {
		b.FinalizedCheckpoint = new(phase0.Checkpoint)
	}
	if err = b.FinalizedCheckpoint.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp20 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.FinalizedCheckpointRoot = &tmp20
	hh.Reset()

	// Field (21) 'InactivityScores'
	{
		subIndx := hh.Index()
		for _, i := range b.InactivityScores {
			hh.AppendUint64(i)
		}
		hh.FillUpTo32()
		numItems := uint64(len(b.InactivityScores))
		hh.MerkleizeWithMixin(subIndx, numItems, sszutils.CalculateLimit(1099511627776, numItems, 8))
		tmp21 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.InactivityScoresRoot = &tmp21
		hh.Reset()
	}

	// Field (22) 'CurrentSyncCommittee'
	if b.CurrentSyncCommittee == nil {
		b.CurrentSyncCommittee = new(altair.SyncCommittee)
	}
	if err = b.CurrentSyncCommittee.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp22 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.CurrentSyncCommitteeRoot = &tmp22
	hh.Reset()

	// Field (23) 'NextSyncCommittee'
	if b.NextSyncCommittee == nil {
		b.NextSyncCommittee = new(altair.SyncCommittee)
	}
	if err = b.NextSyncCommittee.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp23 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.NextSyncCommitteeRoot = &tmp23
	hh.Reset()

	// Field (24) 'LatestBlockHash'
	hh.PutBytes(b.LatestBlockHash[:])
	tmp24 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.LatestBlockHashRoot = &tmp24
	hh.Reset()

	// Field (25) 'NextWithdrawalIndex'
	hh.PutUint64(uint64(b.NextWithdrawalIndex))
	tmp25 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.NextWithdrawalIndexRoot = &tmp25
	hh.Reset()

	// Field (26) 'NextWithdrawalValidatorIndex'
	hh.PutUint64(uint64(b.NextWithdrawalValidatorIndex))
	tmp26 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.NextWithdrawalValidatorIndexRoot = &tmp26
	hh.Reset()

	// Field (27) 'HistoricalSummaries'
	{
		subIndx := hh.Index()
		num := uint64(len(b.HistoricalSummaries))
		for _, elem := range b.HistoricalSummaries {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 16777216)
		tmp27 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.HistoricalSummariesRoot = &tmp27
		hh.Reset()
	}

	// Field (28) 'DepositRequestsStartIndex'
	hh.PutUint64(b.DepositRequestsStartIndex)
	tmp28 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.DepositRequestsStartIndexRoot = &tmp28
	hh.Reset()

	// Field (29) 'DepositBalanceToConsume'
	hh.PutUint64(uint64(b.DepositBalanceToConsume))
	tmp29 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.DepositBalanceToConsumeRoot = &tmp29
	hh.Reset()

	// Field (30) 'ExitBalanceToConsume'
	hh.PutUint64(uint64(b.ExitBalanceToConsume))
	tmp30 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.ExitBalanceToConsumeRoot = &tmp30
	hh.Reset()

	// Field (31) 'EarliestExitEpoch'
	hh.PutUint64(uint64(b.EarliestExitEpoch))
	tmp31 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.EarliestExitEpochRoot = &tmp31
	hh.Reset()

	// Field (32) 'ConsolidationBalanceToConsume'
	hh.PutUint64(uint64(b.ConsolidationBalanceToConsume))
	tmp32 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.ConsolidationBalanceToConsumeRoot = &tmp32
	hh.Reset()

	// Field (33) 'EarliestConsolidationEpoch'
	hh.PutUint64(uint64(b.EarliestConsolidationEpoch))
	tmp33 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.EarliestConsolidationEpochRoot = &tmp33
	hh.Reset()

	// Field (34) 'PendingDeposits'
	{
		subIndx := hh.Index()
		num := uint64(len(b.PendingDeposits))
		for _, elem := range b.PendingDeposits {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 134217728)
		tmp34 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.PendingDepositsRoot = &tmp34
		hh.Reset()
	}

	// Field (35) 'PendingPartialWithdrawals'
	{
		subIndx := hh.Index()
		num := uint64(len(b.PendingPartialWithdrawals))
		for _, elem := range b.PendingPartialWithdrawals {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 134217728)
		tmp35 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.PendingPartialWithdrawalsRoot = &tmp35
		hh.Reset()
	}

	// Field (36) 'PendingConsolidations'
	{
		subIndx := hh.Index()
		num := uint64(len(b.PendingConsolidations))
		for _, elem := range b.PendingConsolidations {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 262144)
		tmp36 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.PendingConsolidationsRoot = &tmp36
		hh.Reset()
	}

	// Field (37) 'ProposerLookahead'
	{
		subIndx := hh.Index()
		for _, i := range b.ProposerLookahead {
			hh.AppendUint64(uint64(i))
		}
		hh.Merkleize(subIndx)
		tmp37 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.ProposerLookaheadRoot = &tmp37
		hh.Reset()
	}

	// Field (38) 'Builders'
	{
		subIndx := hh.Index()
		num := uint64(len(b.Builders))
		for _, elem := range b.Builders {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 1099511627776)
		tmp38 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.BuildersRoot = &tmp38
		hh.Reset()
	}

	// Field (39) 'NextWithdrawalBuilderIndex'
	hh.PutUint64(uint64(b.NextWithdrawalBuilderIndex))
	tmp39 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.NextWithdrawalBuilderIndexRoot = &tmp39
	hh.Reset()

	// Field (40) 'ExecutionPayloadAvailability'
	hh.PutBytes(b.ExecutionPayloadAvailability)
	tmp40 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.ExecutionPayloadAvailabilityRoot = &tmp40
	hh.Reset()

	// Field (41) 'BuilderPendingPayments'
	{
		subIndx := hh.Index()
		for _, elem := range b.BuilderPendingPayments {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.Merkleize(subIndx)
		tmp41 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.BuilderPendingPaymentsRoot = &tmp41
		hh.Reset()
	}

	// Field (42) 'BuilderPendingWithdrawals'
	{
		subIndx := hh.Index()
		num := uint64(len(b.BuilderPendingWithdrawals))
		for _, elem := range b.BuilderPendingWithdrawals {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 1099511627776)
		tmp42 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.BuilderPendingWithdrawalsRoot = &tmp42
		hh.Reset()
	}

	// Field (43) 'LatestExecutionPayloadBid'
	if b.LatestExecutionPayloadBid == nil {
		b.LatestExecutionPayloadBid = new(gloas.ExecutionPayloadBid)
	}
	if err = b.LatestExecutionPayloadBid.HashTreeRootWith(hh); err != nil {
		return nil, err
	}
	tmp43 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
	beaconStateTopLevelRoots.LatestExecutionPayloadBidRoot = &tmp43
	hh.Reset()

	// Field (44) 'PayloadExpectedWithdrawals'
	{
		subIndx := hh.Index()
		num := uint64(len(b.PayloadExpectedWithdrawals))
		for _, elem := range b.PayloadExpectedWithdrawals {
			if err = elem.HashTreeRootWith(hh); err != nil {
				return nil, err
			}
		}
		hh.MerkleizeWithMixin(subIndx, num, 1099511627776)
		tmp44 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.PayloadExpectedWithdrawalsRoot = &tmp44
		hh.Reset()
	}

	// Field (45) 'PTCWindow'
	{
		subIndx := hh.Index()
		for _, inner := range b.PTCWindow {
			innerIndx := hh.Index()
			for _, val := range inner {
				hh.AppendUint64(uint64(val))
			}
			hh.Merkleize(innerIndx)
		}
		hh.Merkleize(subIndx)
		tmp45 := phase0.Root(common.ConvertTo32ByteArray(hh.Hash()))
		beaconStateTopLevelRoots.PTCWindowRoot = &tmp45
		hh.Reset()
	}

	return &VersionedBeaconStateTopLevelRoots{
		Version: spec.DataVersionGloas,
		Gloas:   beaconStateTopLevelRoots,
	}, nil
}
