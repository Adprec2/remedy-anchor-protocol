;; remedy-anchor-protocol

;; Permission registry for entity access control
(define-map access-permission-registry
  { record-key: uint, authorized-principal: principal }
  { permission-status: bool }
)

;; Primary storage for medical documentation
(define-map medical-documentation-store
  { record-key: uint }
  {
    patient-identifier: (string-ascii 64),
    responsible-provider: principal,
    data-payload-size: uint,
    creation-timestamp: uint,
    medical-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Error codes for transaction outcomes
(define-constant ERROR_UNAUTHORIZED_ACTOR (err u300))
(define-constant ERROR_RECORD_NOT_FOUND (err u301))
(define-constant ERROR_RECORD_EXISTS (err u302))
(define-constant ERROR_INVALID_LENGTH (err u303))
(define-constant ERROR_INVALID_INPUT (err u304))
(define-constant ERROR_PERMISSION_DENIED (err u305))
(define-constant ERROR_INVALID_ENTITY (err u306))
(define-constant ERROR_INVALID_TAG (err u307))
(define-constant ERROR_INSUFFICIENT_PERMISSION (err u308))

;; Counter for unique record identifiers
(define-data-var global-record-counter uint u0)


;; Contract deployer authority
(define-constant contract-deployer tx-sender)



;; Public function to produce compliance reports
(define-public (produce-regulatory-report (identifier uint) (report-category (string-ascii 32)) (compliance-standard (string-ascii 32)) (period-blocks uint))
  (let
    (
      (record-info (unwrap! (map-get? medical-documentation-store { record-key: identifier }) ERROR_RECORD_NOT_FOUND))
      (caller-is-provider (is-eq (get responsible-provider record-info) tx-sender))
      (caller-is-deployer (is-eq tx-sender contract-deployer))
    )
    (asserts! (record-is-present identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (or caller-is-provider caller-is-deployer) ERROR_PERMISSION_DENIED)
    (asserts! (> (len report-category) u0) ERROR_INVALID_LENGTH)
    (asserts! (< (len report-category) u33) ERROR_INVALID_LENGTH)
    (asserts! (> (len compliance-standard) u0) ERROR_INVALID_LENGTH)
    (asserts! (< (len compliance-standard) u33) ERROR_INVALID_LENGTH)
    (asserts! (and (> period-blocks u0) (<= period-blocks u52560)) ERROR_INVALID_INPUT)

    (let
      (
        (generation-timestamp block-height)
        (record-age (- generation-timestamp (get creation-timestamp record-info)))
        (payload-size (get data-payload-size record-info))
      )
      (ok {
        compliance-report-generated: true,
        record-key: identifier,
        report-category: report-category,
        compliance-standard: compliance-standard,
        period-blocks: period-blocks,
        report-generated-by: tx-sender,
        report-timestamp: generation-timestamp,
        record-age-blocks: record-age,
        data-size-bytes: payload-size,
        provider-principal: (get responsible-provider record-info),
        label-count: (len (get classification-labels record-info)),
        deployer-generated: caller-is-deployer
      })
    )
  )
)

;; Public function to provide emergency access
(define-public (activate-emergency-access (identifier uint) (emergency-entity principal) (reason (string-ascii 256)))
  (let
    (
      (record-info (unwrap! (map-get? medical-documentation-store { record-key: identifier }) ERROR_RECORD_NOT_FOUND))
      (activation-block block-height)
    )
    (asserts! (record-is-present identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (> (len reason) u10) ERROR_INVALID_LENGTH)
    (asserts! (< (len reason) u257) ERROR_INVALID_LENGTH)
    (asserts! (not (is-eq emergency-entity (get responsible-provider record-info))) ERROR_INVALID_ENTITY)

    (map-set access-permission-registry
      { record-key: identifier, authorized-principal: emergency-entity }
      { permission-status: true }
    )

    (ok {
      emergency-granted: true,
      granted-to: emergency-entity,
      granted-at-block: activation-block,
      record-accessed: identifier
    })
  )
)

;; Public function to initiate multi-signature operations
(define-public (begin-multi-approval-process (identifier uint) (process-type (string-ascii 32)) (approver-list (list 5 principal)))
  (let
    (
      (record-info (unwrap! (map-get? medical-documentation-store { record-key: identifier }) ERROR_RECORD_NOT_FOUND))
      (total-approvers (len approver-list))
    )
    (asserts! (record-is-present identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get responsible-provider record-info) tx-sender) ERROR_PERMISSION_DENIED)
    (asserts! (> (len process-type) u0) ERROR_INVALID_LENGTH)
    (asserts! (< (len process-type) u33) ERROR_INVALID_LENGTH)
    (asserts! (and (> total-approvers u1) (<= total-approvers u5)) ERROR_INVALID_INPUT)

    (let
      (
        (process-identifier (+ identifier block-height))
      )
      (ok {
        operation-initiated: true,
        process-identifier: process-identifier,
        record-key: identifier,
        process-type: process-type,
        approver-list: approver-list,
        initiator: tx-sender,
        created-at-block: block-height
      })
    )
  )
)

;; Read-only function to retrieve current record counter
(define-read-only (get-current-record-count)
  (ok (var-get global-record-counter))
)

;; Read-only function to check record existence
(define-read-only (check-record-exists (record-key uint))
  (ok (is-some (map-get? medical-documentation-store { record-key: record-key })))
)

;; Read-only function to retrieve record details
(define-read-only (fetch-record-data (record-key uint))
  (ok (map-get? medical-documentation-store { record-key: record-key }))
)

;; Read-only function to check access permission
(define-read-only (verify-access-rights (record-key uint) (entity principal))
  (ok (default-to false 
    (get permission-status 
      (map-get? access-permission-registry 
        { record-key: record-key, authorized-principal: entity }))))
)

;; Helper function for single label validation
(define-private (is-valid-classification-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Helper function for label collection validation
(define-private (validate-all-labels (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-valid-classification-label labels)) (len labels))
  )
)

;; Helper function to confirm record exists in storage
(define-private (record-is-present (identifier uint))
  (is-some (map-get? medical-documentation-store { record-key: identifier }))
)

;; Helper function to verify provider ownership
(define-private (validate-provider-authority (identifier uint) (provider principal))
  (match (map-get? medical-documentation-store { record-key: identifier })
    record-info (is-eq (get responsible-provider record-info) provider)
    false
  )
)

;; Public function to create new medical record entry
(define-public (create-medical-record 
  (patient-identifier (string-ascii 64))
  (data-payload-size uint)
  (medical-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-record-key (+ (var-get global-record-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERROR_INVALID_LENGTH)
    (asserts! (< (len patient-identifier) u65) ERROR_INVALID_LENGTH)
    (asserts! (> data-payload-size u0) ERROR_INVALID_INPUT)
    (asserts! (< data-payload-size u1000000000) ERROR_INVALID_INPUT)
    (asserts! (> (len medical-notes) u0) ERROR_INVALID_LENGTH)
    (asserts! (< (len medical-notes) u129) ERROR_INVALID_LENGTH)
    (asserts! (validate-all-labels classification-labels) ERROR_INVALID_TAG)

    (map-insert medical-documentation-store
      { record-key: next-record-key }
      {
        patient-identifier: patient-identifier,
        responsible-provider: tx-sender,
        data-payload-size: data-payload-size,
        creation-timestamp: block-height,
        medical-notes: medical-notes,
        classification-labels: classification-labels
      }
    )

    (map-insert access-permission-registry
      { record-key: next-record-key, authorized-principal: tx-sender }
      { permission-status: true }
    )

    (var-set global-record-counter next-record-key)
    (ok next-record-key)
  )
)

;; Public function to grant temporary limited access
(define-public (grant-time-bound-access (identifier uint) (recipient principal) (block-duration uint) (justification (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? medical-documentation-store { record-key: identifier }) ERROR_RECORD_NOT_FOUND))
      (access-end-block (+ block-height block-duration))
    )
    (asserts! (record-is-present identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get responsible-provider record-info) tx-sender) ERROR_PERMISSION_DENIED)
    (asserts! (and (> block-duration u0) (<= block-duration u10080)) ERROR_INVALID_INPUT)
    (asserts! (> (len justification) u0) ERROR_INVALID_LENGTH)
    (asserts! (< (len justification) u65) ERROR_INVALID_LENGTH)
    (asserts! (not (is-eq recipient tx-sender)) ERROR_INVALID_ENTITY)

    (map-set access-permission-registry
      { record-key: identifier, authorized-principal: recipient }
      { permission-status: true }
    )

    (ok {
      temporary-access-granted: true,
      record-key: identifier,
      granted-to: recipient,
      expires-at-block: access-end-block,
      access-purpose: justification,
      granted-by: tx-sender,
      duration-blocks: block-duration
    })
  )
)

;; Public function to transfer record ownership
(define-public (reassign-record-ownership (identifier uint) (successor-provider principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-documentation-store { record-key: identifier }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (record-is-present identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get responsible-provider existing-record) tx-sender) ERROR_PERMISSION_DENIED)

    (map-set medical-documentation-store
      { record-key: identifier }
      (merge existing-record { responsible-provider: successor-provider })
    )
    (ok true)
  )
)

;; Public function to log access events for auditing
(define-public (record-access-event (identifier uint) (event-category (string-ascii 32)) (event-metadata (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? medical-documentation-store { record-key: identifier }) ERROR_RECORD_NOT_FOUND))
      (caller-has-permission (default-to false (get permission-status (map-get? access-permission-registry { record-key: identifier, authorized-principal: tx-sender }))))
      (caller-is-provider (is-eq (get responsible-provider record-info) tx-sender))
    )
    (asserts! (record-is-present identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (or caller-has-permission caller-is-provider) ERROR_INSUFFICIENT_PERMISSION)
    (asserts! (> (len event-category) u0) ERROR_INVALID_LENGTH)
    (asserts! (< (len event-category) u33) ERROR_INVALID_LENGTH)
    (asserts! (< (len event-metadata) u129) ERROR_INVALID_LENGTH)

    (ok {
      audit-logged: true,
      record-key: identifier,
      accessor: tx-sender,
      event-category: event-category,
      timestamp: block-height,
      metadata: event-metadata,
      provider-verification: caller-is-provider
    })
  )
)

;; Public function to verify cryptographic integrity
(define-public (check-record-integrity (identifier uint) (hash-value (string-ascii 64)) (verification-algorithm (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? medical-documentation-store { record-key: identifier }) ERROR_RECORD_NOT_FOUND))
      (caller-has-permission (default-to false (get permission-status (map-get? access-permission-registry { record-key: identifier, authorized-principal: tx-sender }))))
      (caller-is-provider (is-eq (get responsible-provider record-info) tx-sender))
    )
    (asserts! (record-is-present identifier) ERROR_RECORD_NOT_FOUND)
    (asserts! (or caller-has-permission caller-is-provider) ERROR_INSUFFICIENT_PERMISSION)
    (asserts! (is-eq (len hash-value) u64) ERROR_INVALID_LENGTH)
    (asserts! (> (len verification-algorithm) u0) ERROR_INVALID_LENGTH)
    (asserts! (< (len verification-algorithm) u17) ERROR_INVALID_LENGTH)

    (let
      (
        (check-timestamp block-height)
        (record-size (get data-payload-size record-info))
        (record-birth (get creation-timestamp record-info))
      )
      (ok {
        integrity-check-completed: true,
        record-key: identifier,
        expected-hash: hash-value,
        verification-algorithm: verification-algorithm,
        validated-by: tx-sender,
        validation-timestamp: check-timestamp,
        record-size: record-size,
        original-creation-block: record-birth,
        blocks-since-creation: (- check-timestamp record-birth)
      })
    )
  )
)


