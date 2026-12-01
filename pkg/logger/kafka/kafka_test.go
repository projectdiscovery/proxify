package kafka

import (
	"testing"

	"github.com/IBM/sarama"
	"github.com/IBM/sarama/mocks"
	"github.com/projectdiscovery/proxify/pkg/types"
)

func TestSaveProducesToTopic(t *testing.T) {
	producer := mocks.NewSyncProducer(t, nil)
	producer.ExpectSendMessageWithMessageCheckerFunctionAndSucceed(func(msg *sarama.ProducerMessage) error {
		if msg.Topic != "proxify" {
			t.Errorf("topic = %q, want proxify", msg.Topic)
		}
		v, err := msg.Value.Encode()
		if err != nil || string(v) != "payload" {
			t.Errorf("value = %q, %v", v, err)
		}
		return nil
	})
	c := &Client{producer: producer, topic: "proxify"}
	if err := c.Save(types.HTTPTransaction{DataString: "payload"}); err != nil {
		t.Fatal(err)
	}
	if err := producer.Close(); err != nil {
		t.Fatal(err)
	}
}
