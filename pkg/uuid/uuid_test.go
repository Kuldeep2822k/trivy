package uuid_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/uuid"
)

func TestNewV7(t *testing.T) {
	id, err := uuid.NewV7()
	require.NoError(t, err)
	assert.NotEqual(t, uuid.Nil, id)
	assert.Equal(t, 7, int(id.Version()))
}

func TestSetFakeUUIDV7(t *testing.T) {
	uuid.SetFakeUUIDV7(t, "00000000-0000-0000-0000-00000000000%d")

	id1, err := uuid.NewV7()
	require.NoError(t, err)
	assert.Equal(t, "00000000-0000-0000-0000-000000000001", id1.String())

	id2, err := uuid.NewV7()
	require.NoError(t, err)
	assert.Equal(t, "00000000-0000-0000-0000-000000000002", id2.String())
}

func TestNew(t *testing.T) {
	id := uuid.New()
	assert.NotEqual(t, uuid.Nil, id)
	assert.Equal(t, 4, int(id.Version()))
}

func TestSetFakeUUID(t *testing.T) {
	uuid.SetFakeUUID(t, "00000000-0000-0000-0000-00000000000%d")

	id1 := uuid.New()
	assert.Equal(t, "00000000-0000-0000-0000-000000000001", id1.String())

	id2 := uuid.New()
	assert.Equal(t, "00000000-0000-0000-0000-000000000002", id2.String())
}
