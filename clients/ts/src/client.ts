import { operations, type Operations } from "./generated.ts";
import { createListeners } from "./listeners.ts";
import {
  type CallOptions,
  type ClientOptions,
  createSend,
  type Operation,
  type Result,
} from "./transport.ts";

/** The end of one operation. */
export interface OperationEvent {
  /** The identifier of the operation, for example `credentials.sign_in`. */
  operation: string;
  /** `true` if the operation can change the answer of `GET /v1/session`. */
  changesSession: boolean;
  result: Result<unknown, string>;
}

/** The client: the operations of each feature. */
export interface Client extends Operations {
  /** Calls `listener` after each operation. The result of this function removes the listener. */
  onResult(listener: (event: OperationEvent) => void): () => void;
}

/** Makes a client. It throws only for a base URL that is not correct. */
export function createClient(options: ClientOptions): Client {
  const listeners = createListeners<OperationEvent>();
  const request = createSend(options);
  const send = async <Data, Code extends string>(
    operation: Operation<Code>,
    input: object | undefined,
    call: CallOptions | undefined,
  ) => {
    const result = await request<Data, Code>(operation, input, call);
    listeners.call({
      operation: operation.id,
      changesSession: operation.changesSession,
      result: result as Result<unknown, string>,
    });
    return result;
  };
  return { ...operations(send), onResult: listeners.add };
}
